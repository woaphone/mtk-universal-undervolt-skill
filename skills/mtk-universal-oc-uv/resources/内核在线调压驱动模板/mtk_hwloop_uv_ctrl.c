// SPDX-License-Identifier: GPL-2.0
/*
 * MTK Hardware-Loop Live Undervolt Controller (MCUPM 0x245F IPI Client)
 *
 * Works with MCUPM firmware patched by:
 *   MTK全机型通用硬件闭环降压自动定位与打包工具.py --enable-ko-iface
 *
 * Communication protocol (two-layer MTK CH_S_PLATFORM=0 + PTP3 SRAM window):
 *   1. Write inner 4-word packet to MCUPM SRAM window (default 0x0C0DF350):
 *        +0x08: cmd    = 0x245F
 *        +0x0C: subcmd = 0 (QUERY) | 1 (SET_AND_APPLY) | 2 (RESET_TO_BOOT) | 3 (QUERY_CORE_DOMAIN)
 *        +0x10: arg2   = domain_id (or 0xFF for API info / core_idx for subcmd=3)
 *        +0x14: arg3   = scale32 (0..32, where 32 = 100% stock margin, 24 = 75%)
 *        +0x04: ack    = 0
 *        +0x00: ready  = 1
 *   2. Trigger MCUPM CH_S_PLATFORM (channel 0) with outer 4-word trigger [0x2457, 0, 0, 0],
 *      via kernel exported mtk_ipi_send_compl(get_mcupm_ipidev(), CH_S_PLATFORM, ...),
 *      or via optional direct mailbox MMIO fallback if symbols are absent.
 *   3. Wait for +0x04 (ack == 1) and read return status from +0x18 (result).
 *
 * Sysfs interface: /sys/kernel/mtk_hwloop_uv/
 *   - status          (RO): firmware API version, auto-detected clusters, live k/32 & %
 *   - set             (WO): write "<domain_id> <k32>" or "<domain_id> <pct>%" (e.g. "1 24" or "4 87.5%")
 *   - set_all         (WO): write "<k32>" or "<pct>%" to apply across all detected domains
 *   - reset           (WO): write "1" to restore firmware boot-time default scales & re-commit Brisket
 *   - domain_<id>     (RW): per-domain direct node created dynamically from MCUPM topology query
 */

#include <linux/delay.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/types.h>

#define DRV_NAME                "mtk_hwloop_uv"

#define UV_OUTER_TRIGGER_CMD    0x2457U
#define UV_IPI_CMD_LIVE         0x245FU
#define UV_SUBCMD_QUERY         0U
#define UV_SUBCMD_SET_APPLY     1U
#define UV_SUBCMD_RESET_BOOT    2U
#define UV_SUBCMD_QUERY_CORE    3U

#define UV_API_INFO_ARG         0xFFU
#define UV_API_VER_MASK         0xFFFFU
#define UV_API_VER_EXPECTED     0x3201U

#define UV_MAX_CORES            16U
#define UV_MAX_DOMAINS          16U

/* PTP3 SRAM mailbox window offsets relative to ptp3_sram_phys (MT6989: 0x0C0DF350) */
#define WIN_OFF_READY           0x00U
#define WIN_OFF_ACK             0x04U
#define WIN_OFF_CMD             0x08U
#define WIN_OFF_ARG1            0x0CU
#define WIN_OFF_ARG2            0x10U
#define WIN_OFF_ARG3            0x14U
#define WIN_OFF_RESULT          0x18U
#define WIN_MAP_SIZE            0x40U

/*
 * Module parameters (defaults match MT6989 / rothko; override on other MTK SoCs
 * or leave ptp3_sram_phys=0 to auto-derive from DT mediatek,mcupm mbox0_base - 0x2B0).
 */
static u64 ptp3_sram_phys;
module_param(ptp3_sram_phys, ullong, 0444);
MODULE_PARM_DESC(ptp3_sram_phys, "Physical address of MCUPM PTP3 SRAM window (0 = auto from DT mcupm)");

static u32 ptp3_sram_vma = 0x5F350U;
module_param(ptp3_sram_vma, uint, 0444);
MODULE_PARM_DESC(ptp3_sram_vma, "MCUPM internal VMA of PTP3 SRAM window (default 0x5F350)");

static u32 mbox0_sram_vma = 0x5F600U;
module_param(mbox0_sram_vma, uint, 0444);
MODULE_PARM_DESC(mbox0_sram_vma, "MCUPM internal VMA of mbox0_base for DT auto-derivation (default 0x5F600)");

static int platform_ipi_ch;
module_param(platform_ipi_ch, int, 0444);
MODULE_PARM_DESC(platform_ipi_ch, "MCUPM CH_S_PLATFORM IPI channel index (default 0)");

static u32 ack_timeout_ms = 500U;
module_param(ack_timeout_ms, uint, 0644);
MODULE_PARM_DESC(ack_timeout_ms, "Timeout in ms waiting for MCUPM PTP3 window ACK");

/*
 * Optional MTK kernel IPI symbols.
 * Using weak / direct prototypes keeps out-of-tree compilation independent of
 * vendor header tree differences across Android GKI 6.1 / 6.6 / 6.12 / 6.18.
 */
struct mtk_ipi_device;

#ifndef CONFIG_MTK_UV_NO_IPI_SYM
extern struct mtk_ipi_device *get_mcupm_ipidev(void);
extern int mtk_ipi_send_compl(struct mtk_ipi_device *ipidev, int ipi_id,
			      int opt, void *data, int len, unsigned long timeout);
#endif

#define IPI_SEND_POLLING 0

struct uv_domain_node {
	struct kobj_attribute attr;
	u32 domain_id;
	char name[24];
	u32 core_mask;
};

struct uv_ctrl_ctx {
	struct mutex lock;
	void __iomem *win_base;
	phys_addr_t win_phys;
	struct kobject *kobj;
	u32 total_entries;
	u32 api_ver;
	u32 core_domain[UV_MAX_CORES];
	u32 num_domains;
	struct uv_domain_node domains[UV_MAX_DOMAINS];
	bool ready;
};

static struct uv_ctrl_ctx *g_ctx;

static int resolve_ptp3_sram_phys(phys_addr_t *out_phys)
{
	struct device_node *np;
	struct resource res;
	int idx;

	if (ptp3_sram_phys != 0) {
		*out_phys = (phys_addr_t)ptp3_sram_phys;
		return 0;
	}

	np = of_find_compatible_node(NULL, NULL, "mediatek,mcupm");
	if (!np) {
		pr_err(DRV_NAME ": DT node mediatek,mcupm not found; pass ptp3_sram_phys=0x...\n");
		return -ENODEV;
	}

	idx = of_property_match_string(np, "reg-names", "mbox0_base");
	if (idx < 0)
		idx = 1;

	if (of_address_to_resource(np, idx, &res) == 0 && res.start >= mbox0_sram_vma) {
		phys_addr_t sram_base = res.start - mbox0_sram_vma;
		*out_phys = sram_base + ptp3_sram_vma;
		of_node_put(np);
		pr_info(DRV_NAME ": auto-derived PTP3 SRAM window phys=%pa (mbox0=%pa)\n",
			out_phys, &res.start);
		return 0;
	}

	of_node_put(np);
	pr_err(DRV_NAME ": failed to derive PTP3 SRAM window from DT; pass ptp3_sram_phys=0x...\n");
	return -EINVAL;
}

static int uv_send_cmd_locked(struct uv_ctrl_ctx *ctx, u32 subcmd, u32 arg2, u32 arg3, u32 *out_ret)
{
	u32 outer_msg[4] = { UV_OUTER_TRIGGER_CMD, 0, 0, 0 };
	unsigned long deadline;
	int rc;

#ifdef CONFIG_MTK_UV_NO_IPI_SYM
	return -EOPNOTSUPP;
#else
	struct mtk_ipi_device *ipidev = get_mcupm_ipidev();
	if (!ipidev) {
		pr_err(DRV_NAME ": get_mcupm_ipidev() returned NULL\n");
		return -ENODEV;
	}

	/* Prepare inner 4-word request in MCUPM PTP3 SRAM shared window */
	writel(0, ctx->win_base + WIN_OFF_ACK);
	writel(UV_IPI_CMD_LIVE, ctx->win_base + WIN_OFF_CMD);
	writel(subcmd, ctx->win_base + WIN_OFF_ARG1);
	writel(arg2, ctx->win_base + WIN_OFF_ARG2);
	writel(arg3, ctx->win_base + WIN_OFF_ARG3);
	wmb();
	writel(1, ctx->win_base + WIN_OFF_READY);
	wmb();

	/* Kick CH_S_PLATFORM=0 with outer trigger 0x2457 */
	rc = mtk_ipi_send_compl(ipidev, platform_ipi_ch, IPI_SEND_POLLING,
				outer_msg, ARRAY_SIZE(outer_msg), ack_timeout_ms);
	if (rc) {
		pr_err(DRV_NAME ": mtk_ipi_send_compl(ch=%d) failed: %d\n", platform_ipi_ch, rc);
		writel(0, ctx->win_base + WIN_OFF_READY);
		return rc;
	}

	deadline = jiffies + msecs_to_jiffies(ack_timeout_ms);
	while (readl(ctx->win_base + WIN_OFF_ACK) == 0) {
		if (time_after(jiffies, deadline)) {
			pr_err(DRV_NAME ": timeout waiting for MCUPM PTP3 window ACK\n");
			return -ETIMEDOUT;
		}
		usleep_range(100, 300);
	}
	rmb();
	if (out_ret)
		*out_ret = readl(ctx->win_base + WIN_OFF_RESULT);
	return 0;
#endif
}

/* Parse either integer "24" (0..32) or percentage "75%" / "81.25%" -> 0..32 */
static int parse_k32_token(const char *raw, u32 *out_k32)
{
	char buf[32];
	size_t len;
	char *p;
	bool is_pct = false;
	unsigned long int_part = 0, frac_part = 0, frac_div = 1;
	u64 scaled;

	if (!raw || !*raw)
		return -EINVAL;

	strscpy(buf, raw, sizeof(buf));
	p = strim(buf);
	len = strlen(p);
	if (len == 0)
		return -EINVAL;

	if (p[len - 1] == '%') {
		is_pct = true;
		p[len - 1] = '\0';
		p = strim(p);
	}

	{
		char *dot = strchr(p, '.');
		if (dot) {
			size_t i;
			*dot = '\0';
			if (kstrtoul(p, 10, &int_part))
				return -EINVAL;
			dot++;
			for (i = 0; dot[i] && i < 4; i++) {
				if (dot[i] < '0' || dot[i] > '9')
					return -EINVAL;
				frac_part = frac_part * 10 + (dot[i] - '0');
				frac_div *= 10;
			}
			is_pct = true;
		} else {
			if (kstrtoul(p, 10, &int_part))
				return -EINVAL;
			if (!is_pct && int_part > 32)
				is_pct = true;
		}
	}

	if (!is_pct) {
		if (int_part > 32)
			return -ERANGE;
		*out_k32 = (u32)int_part;
		return 0;
	}

	/* Round((int_part + frac_part/frac_div) * 32 / 100) */
	scaled = ((u64)int_part * frac_div + frac_part) * 32ULL;
	scaled = (scaled + 50ULL * frac_div) / (100ULL * frac_div);
	if (scaled > 32ULL)
		return -ERANGE;
	*out_k32 = (u32)scaled;
	return 0;
}

static ssize_t domain_attr_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct uv_domain_node *node = container_of(attr, struct uv_domain_node, attr);
	u32 k32 = 0;
	int rc;

	mutex_lock(&g_ctx->lock);
	rc = uv_send_cmd_locked(g_ctx, UV_SUBCMD_QUERY, node->domain_id, 0, &k32);
	mutex_unlock(&g_ctx->lock);
	if (rc)
		return rc;
	if (k32 > 32)
		return -EIO;

	return sysfs_emit(buf, "%u/32 (%u.%02u%%) core_mask=0x%x\n",
			  k32, (k32 * 100U) / 32U, ((k32 * 10000U) / 32U) % 100U,
			  node->core_mask);
}

static ssize_t domain_attr_store(struct kobject *kobj, struct kobj_attribute *attr,
				 const char *buf, size_t count)
{
	struct uv_domain_node *node = container_of(attr, struct uv_domain_node, attr);
	u32 k32 = 32, ret_val = 0;
	int rc;

	rc = parse_k32_token(buf, &k32);
	if (rc)
		return rc;

	mutex_lock(&g_ctx->lock);
	rc = uv_send_cmd_locked(g_ctx, UV_SUBCMD_SET_APPLY, node->domain_id, k32, &ret_val);
	mutex_unlock(&g_ctx->lock);
	if (rc)
		return rc;
	if ((ret_val >> 16) != 1U)
		return -EIO;

	pr_info(DRV_NAME ": domain %u -> %u/32 (%u.%02u%%) applied (ret=0x%x)\n",
		node->domain_id, k32, (k32 * 100U) / 32U, ((k32 * 10000U) / 32U) % 100U, ret_val);
	return count;
}

static ssize_t status_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	int len = 0;
	u32 i;

	mutex_lock(&g_ctx->lock);
	len += sysfs_emit_at(buf, len,
			     "api=0x%04x entries=%u sram_win=%pa domains=%u\n",
			     g_ctx->api_ver, g_ctx->total_entries,
			     &g_ctx->win_phys, g_ctx->num_domains);
	for (i = 0; i < g_ctx->num_domains; i++) {
		struct uv_domain_node *d = &g_ctx->domains[i];
		u32 k32 = 0;
		int rc = uv_send_cmd_locked(g_ctx, UV_SUBCMD_QUERY, d->domain_id, 0, &k32);
		if (rc == 0 && k32 <= 32) {
			len += sysfs_emit_at(buf, len,
					     "domain_%u: %u/32 (%u.%02u%%) core_mask=0x%x\n",
					     d->domain_id, k32,
					     (k32 * 100U) / 32U, ((k32 * 10000U) / 32U) % 100U,
					     d->core_mask);
		} else {
			len += sysfs_emit_at(buf, len,
					     "domain_%u: ERR(rc=%d ret=0x%x) core_mask=0x%x\n",
					     d->domain_id, rc, k32, d->core_mask);
		}
	}
	mutex_unlock(&g_ctx->lock);
	return len;
}

static ssize_t set_store(struct kobject *kobj, struct kobj_attribute *attr,
			 const char *buf, size_t count)
{
	char kbuf[64], *p, *tok_dom, *tok_val;
	u32 dom = 0, k32 = 32, ret_val = 0;
	int rc;

	strscpy(kbuf, buf, sizeof(kbuf));
	p = strim(kbuf);
	tok_dom = strsep(&p, " \t=:,");
	if (!tok_dom || !p)
		return -EINVAL;
	tok_val = strim(p);

	if (kstrtou32(tok_dom, 0, &dom) || dom >= UV_MAX_DOMAINS)
		return -EINVAL;
	rc = parse_k32_token(tok_val, &k32);
	if (rc)
		return rc;

	mutex_lock(&g_ctx->lock);
	rc = uv_send_cmd_locked(g_ctx, UV_SUBCMD_SET_APPLY, dom, k32, &ret_val);
	mutex_unlock(&g_ctx->lock);
	if (rc)
		return rc;
	if ((ret_val >> 16) != 1U)
		return -EIO;
	return count;
}

static ssize_t set_all_store(struct kobject *kobj, struct kobj_attribute *attr,
			     const char *buf, size_t count)
{
	u32 k32 = 32, i, ret_val = 0;
	int rc;

	rc = parse_k32_token(buf, &k32);
	if (rc)
		return rc;

	mutex_lock(&g_ctx->lock);
	for (i = 0; i < g_ctx->num_domains; i++) {
		rc = uv_send_cmd_locked(g_ctx, UV_SUBCMD_SET_APPLY,
					g_ctx->domains[i].domain_id, k32, &ret_val);
		if (rc) {
			mutex_unlock(&g_ctx->lock);
			return rc;
		}
	}
	mutex_unlock(&g_ctx->lock);
	return count;
}

static ssize_t reset_store(struct kobject *kobj, struct kobj_attribute *attr,
			   const char *buf, size_t count)
{
	u32 ret_val = 0;
	int rc;

	mutex_lock(&g_ctx->lock);
	rc = uv_send_cmd_locked(g_ctx, UV_SUBCMD_RESET_BOOT, 0, 0, &ret_val);
	mutex_unlock(&g_ctx->lock);
	if (rc)
		return rc;
	if ((ret_val >> 16) != 2U)
		return -EIO;
	pr_info(DRV_NAME ": restored MCUPM boot-default scales (ret=0x%x)\n", ret_val);
	return count;
}

static struct kobj_attribute attr_status  = __ATTR_RO(status);
static struct kobj_attribute attr_set     = __ATTR_WO(set);
static struct kobj_attribute attr_set_all = __ATTR_WO(set_all);
static struct kobj_attribute attr_reset   = __ATTR_WO(reset);

static struct attribute *base_attrs[] = {
	&attr_status.attr,
	&attr_set.attr,
	&attr_set_all.attr,
	&attr_reset.attr,
	NULL,
};

static const struct attribute_group base_attr_group = {
	.attrs = base_attrs,
};

static int discover_firmware_topology(struct uv_ctrl_ctx *ctx)
{
	u32 info_ret = 0, i, j;
	int rc;

	mutex_lock(&ctx->lock);
	rc = uv_send_cmd_locked(ctx, UV_SUBCMD_QUERY, UV_API_INFO_ARG, 0, &info_ret);
	if (rc) {
		mutex_unlock(&ctx->lock);
		return rc;
	}
	if ((info_ret & UV_API_VER_MASK) != UV_API_VER_EXPECTED) {
		mutex_unlock(&ctx->lock);
		pr_err(DRV_NAME ": MCUPM firmware does not expose UV32 API (ret=0x%08x)\n", info_ret);
		return -ENODEV;
	}

	ctx->api_ver = info_ret & UV_API_VER_MASK;
	ctx->total_entries = min_t(u32, info_ret >> 16, UV_MAX_CORES);
	ctx->num_domains = 0;

	for (i = 0; i < ctx->total_entries; i++) {
		u32 dom = 0;
		bool exists = false;

		rc = uv_send_cmd_locked(ctx, UV_SUBCMD_QUERY_CORE, i, 0, &dom);
		if (rc || dom >= UV_MAX_DOMAINS)
			continue;
		ctx->core_domain[i] = dom;

		for (j = 0; j < ctx->num_domains; j++) {
			if (ctx->domains[j].domain_id == dom) {
				ctx->domains[j].core_mask |= BIT(i);
				exists = true;
				break;
			}
		}
		if (!exists && ctx->num_domains < UV_MAX_DOMAINS) {
			struct uv_domain_node *d = &ctx->domains[ctx->num_domains++];
			d->domain_id = dom;
			d->core_mask = BIT(i);
			scnprintf(d->name, sizeof(d->name), "domain_%u", dom);
			sysfs_attr_init(&d->attr.attr);
			d->attr.attr.name = d->name;
			d->attr.attr.mode = 0644;
			d->attr.show = domain_attr_show;
			d->attr.store = domain_attr_store;
		}
	}
	mutex_unlock(&ctx->lock);
	return 0;
}

static int __init mtk_hwloop_uv_init(void)
{
	int rc;
	u32 i;

	g_ctx = kzalloc(sizeof(*g_ctx), GFP_KERNEL);
	if (!g_ctx)
		return -ENOMEM;
	mutex_init(&g_ctx->lock);

	rc = resolve_ptp3_sram_phys(&g_ctx->win_phys);
	if (rc)
		goto err_free;

	g_ctx->win_base = ioremap(g_ctx->win_phys, WIN_MAP_SIZE);
	if (!g_ctx->win_base) {
		rc = -ENOMEM;
		goto err_free;
	}

	rc = discover_firmware_topology(g_ctx);
	if (rc)
		goto err_unmap;

	g_ctx->kobj = kobject_create_and_add(DRV_NAME, kernel_kobj);
	if (!g_ctx->kobj) {
		rc = -ENOMEM;
		goto err_unmap;
	}

	rc = sysfs_create_group(g_ctx->kobj, &base_attr_group);
	if (rc)
		goto err_kobj;

	for (i = 0; i < g_ctx->num_domains; i++) {
		rc = sysfs_create_file(g_ctx->kobj, &g_ctx->domains[i].attr.attr);
		if (rc)
			goto err_doms;
	}

	g_ctx->ready = true;
	pr_info(DRV_NAME ": ready (/sys/kernel/%s, entries=%u, domains=%u)\n",
		DRV_NAME, g_ctx->total_entries, g_ctx->num_domains);
	return 0;

err_doms:
	while (i--)
		sysfs_remove_file(g_ctx->kobj, &g_ctx->domains[i].attr.attr);
	sysfs_remove_group(g_ctx->kobj, &base_attr_group);
err_kobj:
	kobject_put(g_ctx->kobj);
err_unmap:
	iounmap(g_ctx->win_base);
err_free:
	kfree(g_ctx);
	g_ctx = NULL;
	return rc;
}

static void __exit mtk_hwloop_uv_exit(void)
{
	u32 i;

	if (!g_ctx)
		return;
	for (i = 0; i < g_ctx->num_domains; i++)
		sysfs_remove_file(g_ctx->kobj, &g_ctx->domains[i].attr.attr);
	sysfs_remove_group(g_ctx->kobj, &base_attr_group);
	kobject_put(g_ctx->kobj);
	iounmap(g_ctx->win_base);
	kfree(g_ctx);
	g_ctx = NULL;
	pr_info(DRV_NAME ": unloaded\n");
}

module_init(mtk_hwloop_uv_init);
module_exit(mtk_hwloop_uv_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("woaphone / MTK HW-Loop UV");
MODULE_DESCRIPTION("Live Hardware-Loop Undervolt Controller via MCUPM 0x245F IPI");
