/*
 * Virtual tunnel interfaces ("vti" and "vti6") for IPsec tunnel mode.
 *
 * Provides the rtnetlink interface of the upstream ip_vti/ip6_vti drivers,
 * which Linux 3.4 lacks, for both outer address families.
 *
 * Transmit: packets routed to the device are looked up in the policy database
 * with the output key as mark, and leave through the resulting bundle.
 * Receive: the input key of the tunnel matching the outer addresses is used as
 * mark for the state lookup. The decapsulated packet is checked against the
 * inbound policy with the same mark and then shows up on the device.
 *
 * A device with loopback addresses stands for a tunnel whose endpoints are only
 * in its policies, as with an xfrm interface. Android creates its VPN tunnels
 * this way. Such a device takes the states that its policies ask for.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 as published by
 * the Free Software Foundation.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/if_arp.h>
#include <linux/if_tunnel.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/rculist.h>
#include <linux/rtnetlink.h>
#include <net/dst.h>
#include <net/icmp.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/rtnetlink.h>
#include <net/xfrm.h>

struct vti_tunnel {
	struct hlist_node	node;
	struct net_device	*dev;
	unsigned short		family;		/* of the outer addresses */
	xfrm_address_t		local;
	xfrm_address_t		remote;
	__be32			i_key;
	__be32			o_key;
	spinlock_t		rx_lock;	/* receive statistics */
};

struct vti_net {
	struct hlist_head	tunnels;	/* changed under RTNL, read under RCU */
};

static int vti_net_id __read_mostly;

static bool vti_match(const struct vti_tunnel *t, unsigned short family,
		      const xfrm_address_t *local, const xfrm_address_t *remote)
{
	return t->family == family &&
	       !xfrm_addr_cmp(&t->local, local, family) &&
	       !xfrm_addr_cmp(&t->remote, remote, family);
}

/* Returns true if the device's addresses are placeholders, see above */
static bool vti_any_endpoint(const struct vti_tunnel *t)
{
	if (t->family == AF_INET6)
		return ipv6_addr_loopback((const struct in6_addr *)&t->local) &&
		       ipv6_addr_loopback((const struct in6_addr *)&t->remote);
	return ipv4_is_loopback(t->local.a4) && ipv4_is_loopback(t->remote.a4);
}

/* Receive */

static bool vti_rcv_policy_ok(const struct vti_tunnel *t, struct sk_buff *skb)
{
	skb->mark = be32_to_cpu(t->i_key);
	return xfrm_policy_check(NULL, XFRM_POLICY_IN, skb,
				 skb->protocol == htons(ETH_P_IPV6) ?
				 AF_INET6 : AF_INET);
}

/*
 * Get the mark for the state lookup of a received IPsec packet. Returns false
 * and leaves the mark alone if no tunnel has the outer addresses.
 */
bool xfrm_vti_input_mark(struct net *net, const struct sk_buff *skb,
			 unsigned int family, u32 *mark)
{
	struct vti_net *vn = net_generic(net, vti_net_id);
	const xfrm_address_t *local, *remote;
	struct vti_tunnel *t;
	struct hlist_node *n;
	bool found = false;

	if (hlist_empty(&vn->tunnels))
		return false;

	if (family == AF_INET) {
		local = (const xfrm_address_t *)&ip_hdr(skb)->daddr;
		remote = (const xfrm_address_t *)&ip_hdr(skb)->saddr;
	} else if (family == AF_INET6) {
		local = (const xfrm_address_t *)&ipv6_hdr(skb)->daddr;
		remote = (const xfrm_address_t *)&ipv6_hdr(skb)->saddr;
	} else {
		return false;
	}

	rcu_read_lock();
	hlist_for_each_entry_rcu(t, n, &vn->tunnels, node) {
		if ((t->dev->flags & IFF_UP) &&
		    vti_match(t, family, local, remote)) {
			*mark = be32_to_cpu(t->i_key);
			found = true;
			break;
		}
	}
	rcu_read_unlock();

	return found;
}

/*
 * Hand a decapsulated packet to the tunnel device its state belongs to.
 * Returns 0 if there is none, 1 if the packet was passed on, or a negative
 * error if the caller has to drop it.
 */
int xfrm_vti_rcv(struct sk_buff *skb, struct xfrm_state *x)
{
	struct net *net = xs_net(x);
	struct vti_net *vn = net_generic(net, vti_net_id);
	struct vti_tunnel *t;
	struct hlist_node *n;
	u32 mark = skb->mark;
	int ret = 0;

	if (hlist_empty(&vn->tunnels))
		return 0;

	rcu_read_lock();
	hlist_for_each_entry_rcu(t, n, &vn->tunnels, node) {
		/* Android does not set a mark on its states, it matches any key */
		if ((be32_to_cpu(t->i_key) & x->mark.m) == x->mark.v &&
		    vti_match(t, x->props.family, &x->id.daddr, &x->props.saddr))
			goto found;
	}

	/* Only the inbound policy knows the endpoints of these */
	hlist_for_each_entry_rcu(t, n, &vn->tunnels, node) {
		if ((t->dev->flags & IFF_UP) && vti_any_endpoint(t) &&
		    (be32_to_cpu(t->i_key) & x->mark.m) == x->mark.v &&
		    vti_rcv_policy_ok(t, skb))
			goto deliver;
	}
	skb->mark = mark;
	goto out;

found:
	ret = -EPERM;
	if (!(t->dev->flags & IFF_UP))
		goto out;

	if (!vti_rcv_policy_ok(t, skb)) {
		spin_lock_bh(&t->rx_lock);
		t->dev->stats.rx_errors++;
		t->dev->stats.rx_dropped++;
		spin_unlock_bh(&t->rx_lock);
		goto out;
	}

deliver:
	/* From here on this is a new packet that arrived on the tunnel */
	secpath_reset(skb);
	skb->mark = 0;
	skb->dev = t->dev;
	skb->skb_iif = 0;
	skb->rxhash = 0;
	skb_set_queue_mapping(skb, 0);

	spin_lock_bh(&t->rx_lock);
	t->dev->stats.rx_packets++;
	t->dev->stats.rx_bytes += skb->len;
	spin_unlock_bh(&t->rx_lock);

	netif_rx(skb);
	ret = 1;
out:
	rcu_read_unlock();
	return ret;
}

/* Transmit */

static bool vti_state_ok(const struct vti_tunnel *t, const struct xfrm_state *x)
{
	return x && x->props.mode == XFRM_MODE_TUNNEL &&
	       (vti_any_endpoint(t) ||
		vti_match(t, x->props.family, &x->props.saddr, &x->id.daddr));
}

/* Returns true if the packet is too big and the sender has been told */
static bool vti_too_big(struct sk_buff *skb, struct dst_entry *dst)
{
	struct dst_entry *orig = skb_dst(skb);
	u32 mtu = dst_mtu(dst);

	if (skb->protocol == htons(ETH_P_IPV6) && mtu < IPV6_MIN_MTU)
		mtu = IPV6_MIN_MTU;
	if (skb->len <= mtu)
		return false;

	if (skb->protocol == htons(ETH_P_IP)) {
		if (!(ip_hdr(skb)->frag_off & htons(IP_DF)))
			return false;	/* the outer packet gets fragmented */
		orig->ops->update_pmtu(orig, mtu);
		icmp_send(skb, ICMP_DEST_UNREACH, ICMP_FRAG_NEEDED, htonl(mtu));
	} else {
		orig->ops->update_pmtu(orig, mtu);
		icmpv6_send(skb, ICMPV6_PKT_TOOBIG, 0, mtu);
	}
	return true;
}

static netdev_tx_t vti_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct vti_tunnel *t = netdev_priv(dev);
	struct dst_entry *dst = skb_dst(skb);
	unsigned int len = skb->len;
	unsigned short family;
	struct flowi fl;
	int err;

	if (!dst)
		goto carrier_error;

	switch (skb->protocol) {
	case htons(ETH_P_IP):
		if (!pskb_may_pull(skb, sizeof(struct iphdr)))
			goto error;
		family = AF_INET;
		memset(IPCB(skb), 0, sizeof(*IPCB(skb)));
		break;
	case htons(ETH_P_IPV6):
		if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
			goto error;
		family = AF_INET6;
		memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));
		break;
	default:
		goto error;
	}

	memset(&fl, 0, sizeof(fl));
	if (xfrm_decode_session(skb, &fl, family) < 0)
		goto error;
	fl.flowi_mark = be32_to_cpu(t->o_key);

	/* xfrm_lookup() consumes a reference, also when it fails */
	dst_hold(dst);
	dst = xfrm_lookup(dev_net(dev), dst, &fl, NULL, 0);
	if (IS_ERR(dst))
		goto carrier_error;

	if (!vti_state_ok(t, dst->xfrm)) {
		dst_release(dst);
		goto carrier_error;
	}

	if (dst->dev == dev) {
		dst_release(dst);
		dev->stats.collisions++;
		goto error;
	}

	if (vti_too_big(skb, dst)) {
		dst_release(dst);
		goto error;
	}

	nf_reset(skb);
	skb_dst_drop(skb);
	skb_dst_set(skb, dst);
	skb->dev = dst->dev;

	/* net_xmit_eval() evaluates its argument twice */
	err = dst_output(skb);
	if (net_xmit_eval(err) == 0) {
		dev->stats.tx_packets++;
		dev->stats.tx_bytes += len;
	} else {
		dev->stats.tx_errors++;
		dev->stats.tx_aborted_errors++;
	}
	return NETDEV_TX_OK;

carrier_error:
	dev->stats.tx_carrier_errors++;
error:
	dev->stats.tx_errors++;
	kfree_skb(skb);
	return NETDEV_TX_OK;
}

/* Device */

static int vti_change_mtu(struct net_device *dev, int new_mtu)
{
	if (new_mtu < 68 || new_mtu > 65535)
		return -EINVAL;
	dev->mtu = new_mtu;
	return 0;
}

static void vti_uninit(struct net_device *dev)
{
	struct vti_tunnel *t = netdev_priv(dev);

	/* unregister_netdevice() waits for RCU readers before freeing */
	if (!hlist_unhashed(&t->node))
		hlist_del_init_rcu(&t->node);
}

static const struct net_device_ops vti_netdev_ops = {
	.ndo_uninit	= vti_uninit,
	.ndo_start_xmit	= vti_xmit,
	.ndo_change_mtu	= vti_change_mtu,
};

static void vti_setup_common(struct net_device *dev, unsigned short family)
{
	struct vti_tunnel *t = netdev_priv(dev);

	t->dev = dev;
	t->family = family;
	INIT_HLIST_NODE(&t->node);
	spin_lock_init(&t->rx_lock);

	dev->netdev_ops		= &vti_netdev_ops;
	dev->destructor		= free_netdev;
	dev->hard_header_len	= LL_MAX_HEADER + sizeof(struct ipv6hdr);
	dev->flags		= IFF_NOARP;
	dev->features		|= NETIF_F_NETNS_LOCAL;
	dev->priv_flags		&= ~IFF_XMIT_DST_RELEASE;
}

static void vti4_setup(struct net_device *dev)
{
	vti_setup_common(dev, AF_INET);
	dev->type	= ARPHRD_TUNNEL;
	dev->addr_len	= sizeof(struct in_addr);
	dev->mtu	= ETH_DATA_LEN - sizeof(struct iphdr);
}

static void vti6_setup(struct net_device *dev)
{
	vti_setup_common(dev, AF_INET6);
	dev->type	= ARPHRD_TUNNEL6;
	dev->addr_len	= sizeof(struct in6_addr);
	dev->mtu	= ETH_DATA_LEN - sizeof(struct ipv6hdr);
}

/* Netlink */

static int vti_validate(struct nlattr *tb[], struct nlattr *data[])
{
	return tb[IFLA_ADDRESS] ? -EINVAL : 0;
}

static void vti_parse(struct nlattr *data[], unsigned short family,
		      struct vti_tunnel *p)
{
	int len = family == AF_INET6 ? sizeof(struct in6_addr) :
				       sizeof(struct in_addr);

	if (!data)
		return;
	if (data[IFLA_VTI_IKEY])
		p->i_key = nla_get_be32(data[IFLA_VTI_IKEY]);
	if (data[IFLA_VTI_OKEY])
		p->o_key = nla_get_be32(data[IFLA_VTI_OKEY]);
	if (data[IFLA_VTI_LOCAL])
		nla_memcpy(&p->local, data[IFLA_VTI_LOCAL], len);
	if (data[IFLA_VTI_REMOTE])
		nla_memcpy(&p->remote, data[IFLA_VTI_REMOTE], len);
}

static bool vti_exists(struct vti_net *vn, const struct vti_tunnel *p,
		       const struct vti_tunnel *self)
{
	struct vti_tunnel *t;
	struct hlist_node *n;

	hlist_for_each_entry(t, n, &vn->tunnels, node)
		if (t != self && t->i_key == p->i_key &&
		    vti_match(t, p->family, &p->local, &p->remote))
			return true;
	return false;
}

static void vti_apply(struct vti_tunnel *t, const struct vti_tunnel *p)
{
	struct net_device *dev = t->dev;

	t->local = p->local;
	t->remote = p->remote;
	t->i_key = p->i_key;
	t->o_key = p->o_key;
	memcpy(dev->dev_addr, &t->local, dev->addr_len);
	memcpy(dev->broadcast, &t->remote, dev->addr_len);
}

static int vti_newlink(struct net *src_net, struct net_device *dev,
		       struct nlattr *tb[], struct nlattr *data[])
{
	struct vti_net *vn = net_generic(dev_net(dev), vti_net_id);
	struct vti_tunnel *t = netdev_priv(dev);
	struct vti_tunnel p = { .family = t->family };
	int err;

	vti_parse(data, t->family, &p);
	if (vti_exists(vn, &p, NULL))
		return -EEXIST;
	vti_apply(t, &p);

	err = register_netdevice(dev);
	if (!err)
		hlist_add_head_rcu(&t->node, &vn->tunnels);
	return err;
}

static int vti_changelink(struct net_device *dev, struct nlattr *tb[],
			  struct nlattr *data[])
{
	struct vti_net *vn = net_generic(dev_net(dev), vti_net_id);
	struct vti_tunnel *t = netdev_priv(dev);
	struct vti_tunnel p = {
		.family	= t->family,
		.local	= t->local,
		.remote	= t->remote,
		.i_key	= t->i_key,
		.o_key	= t->o_key,
	};

	vti_parse(data, t->family, &p);
	if (vti_exists(vn, &p, t))
		return -EEXIST;

	/* Receivers must not see half-changed addresses */
	hlist_del_init_rcu(&t->node);
	synchronize_net();
	vti_apply(t, &p);
	hlist_add_head_rcu(&t->node, &vn->tunnels);
	netdev_state_change(dev);
	return 0;
}

static size_t vti_get_size(const struct net_device *dev)
{
	return nla_total_size(4) +			/* IFLA_VTI_LINK */
	       nla_total_size(4) +			/* IFLA_VTI_IKEY */
	       nla_total_size(4) +			/* IFLA_VTI_OKEY */
	       nla_total_size(sizeof(struct in6_addr)) + /* IFLA_VTI_LOCAL */
	       nla_total_size(sizeof(struct in6_addr));	/* IFLA_VTI_REMOTE */
}

static int vti_fill_info(struct sk_buff *skb, const struct net_device *dev)
{
	const struct vti_tunnel *t = netdev_priv(dev);

	NLA_PUT_U32(skb, IFLA_VTI_LINK, 0);
	NLA_PUT_BE32(skb, IFLA_VTI_IKEY, t->i_key);
	NLA_PUT_BE32(skb, IFLA_VTI_OKEY, t->o_key);
	NLA_PUT(skb, IFLA_VTI_LOCAL, dev->addr_len, &t->local);
	NLA_PUT(skb, IFLA_VTI_REMOTE, dev->addr_len, &t->remote);
	return 0;

nla_put_failure:
	return -EMSGSIZE;
}

static const struct nla_policy vti4_policy[IFLA_VTI_MAX + 1] = {
	[IFLA_VTI_LINK]		= { .type = NLA_U32 },
	[IFLA_VTI_IKEY]		= { .type = NLA_U32 },
	[IFLA_VTI_OKEY]		= { .type = NLA_U32 },
	[IFLA_VTI_LOCAL]	= { .len = sizeof(struct in_addr) },
	[IFLA_VTI_REMOTE]	= { .len = sizeof(struct in_addr) },
};

static const struct nla_policy vti6_policy[IFLA_VTI_MAX + 1] = {
	[IFLA_VTI_LINK]		= { .type = NLA_U32 },
	[IFLA_VTI_IKEY]		= { .type = NLA_U32 },
	[IFLA_VTI_OKEY]		= { .type = NLA_U32 },
	[IFLA_VTI_LOCAL]	= { .len = sizeof(struct in6_addr) },
	[IFLA_VTI_REMOTE]	= { .len = sizeof(struct in6_addr) },
};

static struct rtnl_link_ops vti4_link_ops __read_mostly = {
	.kind		= "vti",
	.maxtype	= IFLA_VTI_MAX,
	.policy		= vti4_policy,
	.priv_size	= sizeof(struct vti_tunnel),
	.setup		= vti4_setup,
	.validate	= vti_validate,
	.newlink	= vti_newlink,
	.changelink	= vti_changelink,
	.get_size	= vti_get_size,
	.fill_info	= vti_fill_info,
};

static struct rtnl_link_ops vti6_link_ops __read_mostly = {
	.kind		= "vti6",
	.maxtype	= IFLA_VTI_MAX,
	.policy		= vti6_policy,
	.priv_size	= sizeof(struct vti_tunnel),
	.setup		= vti6_setup,
	.validate	= vti_validate,
	.newlink	= vti_newlink,
	.changelink	= vti_changelink,
	.get_size	= vti_get_size,
	.fill_info	= vti_fill_info,
};

static int __net_init vti_init_net(struct net *net)
{
	struct vti_net *vn = net_generic(net, vti_net_id);

	INIT_HLIST_HEAD(&vn->tunnels);
	return 0;
}

static struct pernet_operations vti_net_ops = {
	.init	= vti_init_net,
	.id	= &vti_net_id,
	.size	= sizeof(struct vti_net),
};

static int __init vti_init(void)
{
	int err;

	err = rtnl_link_register(&vti4_link_ops);
	if (err)
		return err;
	err = rtnl_link_register(&vti6_link_ops);
	if (err)
		rtnl_link_unregister(&vti4_link_ops);
	return err;
}

/*
 * The receive hooks are called from the IPsec core as soon as packets can
 * arrive, so the per-net data has to exist before any protocol is registered.
 */
static int __init vti_net_init(void)
{
	return register_pernet_subsys(&vti_net_ops);
}

subsys_initcall(vti_net_init);
device_initcall(vti_init);
