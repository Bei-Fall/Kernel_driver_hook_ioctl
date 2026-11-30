#include <linux/sched.h>
#include <linux/tty.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#if(LINUX_VERSION_CODE >= KERNEL_VERSION(4,14,83))
#include <linux/sched/mm.h>
#endif
#include <asm/cpu.h>
#include <asm/io.h>
#include <asm/page.h>
#include <asm/pgtable.h>

// ============================================================================
// 物理地址翻译 + ioremap 读写 (多页循环), 全部 gyro_* 伪装命名
// 与 paradise_gyro 方案同思路: 纯页表遍历, 不使用会睡眠的 mmap_lock 接口
// ============================================================================

#if(LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 61))
static phys_addr_t gyro_walk_pa(struct mm_struct* mm, uintptr_t va) {

	pgd_t *pgd;
	p4d_t *p4d;
	pmd_t *pmd;
	pte_t *pte;
	pud_t *pud;

	phys_addr_t page_addr;
	uintptr_t page_offset;

	pgd = pgd_offset(mm, va);
	if(pgd_none(*pgd) || pgd_bad(*pgd)) {
		return 0;
	}
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d)) {
		return 0;
	}
	pud = pud_offset(p4d,va);
	if(pud_none(*pud) || pud_bad(*pud)) {
		return 0;
	}
	pmd = pmd_offset(pud,va);
	if(pmd_none(*pmd)) {
		return 0;
	}
	pte = pte_offset_kernel(pmd,va);
	if(pte_none(*pte)) {
		return 0;
	}
	if(!pte_present(*pte)) {
		return 0;
	}
	//页物理地址
	page_addr = (phys_addr_t)(pte_pfn(*pte) << PAGE_SHIFT);
	//页内偏移
	page_offset = va & (PAGE_SIZE-1);

	return page_addr + page_offset;
}
#else
static phys_addr_t gyro_walk_pa(struct mm_struct* mm, uintptr_t va) {

	pgd_t *pgd;
	pmd_t *pmd;
	pte_t *pte;
	pud_t *pud;

	phys_addr_t page_addr;
	uintptr_t page_offset;

	pgd = pgd_offset(mm, va);
	if(pgd_none(*pgd) || pgd_bad(*pgd)) {
		return 0;
	}
	pud = pud_offset(pgd,va);
	if(pud_none(*pud) || pud_bad(*pud)) {
		return 0;
	}
	pmd = pmd_offset(pud,va);
	if(pmd_none(*pmd)) {
		return 0;
	}
	pte = pte_offset_kernel(pmd,va);
	if(pte_none(*pte)) {
		return 0;
	}
	if(!pte_present(*pte)) {
		return 0;
	}
	//页物理地址
	page_addr = (phys_addr_t)(pte_pfn(*pte) << PAGE_SHIFT);
	//页内偏移
	page_offset = va & (PAGE_SIZE-1);

	return page_addr + page_offset;
}
#endif

#ifdef ARCH_HAS_VALID_PHYS_ADDR_RANGE
static size_t gyro_high_mem(void)
{
	struct sysinfo meminfo;
	si_meminfo(&meminfo);
	return (meminfo.totalram * (meminfo.mem_unit / 1024)) << PAGE_SHIFT;
}
#define gyro_valid_phys(addr, count) (addr + count <= gyro_high_mem())
#else
#define gyro_valid_phys(addr, count) true
#endif

static size_t gyro_pa_read(phys_addr_t pa, void* buffer, size_t size) {
	void* mapped;

	if (!pfn_valid(__phys_to_pfn(pa))) {
		return 0;
	}
	if (!gyro_valid_phys(pa, size)) {
		return 0;
	}
	mapped = ioremap_cache(pa, size);
	if (!mapped) {
		return 0;
	}
	if(copy_to_user(buffer, mapped, size)) {
		iounmap(mapped);
		return 0;
	}
	iounmap(mapped);
	return size;
}

static size_t gyro_pa_write(phys_addr_t pa, void* buffer, size_t size) {
	void* mapped;

	if (!pfn_valid(__phys_to_pfn(pa))) {
		return 0;
	}
	if (!gyro_valid_phys(pa, size)) {
		return 0;
	}
	mapped = ioremap_cache(pa, size);
	if (!mapped) {
		return 0;
	}
	if(copy_from_user(mapped, buffer, size)) {
		iounmap(mapped);
		return 0;
	}
	iounmap(mapped);
	return size;
}

bool gyro_read_mem(pid_t pid, uintptr_t addr, void* buffer, size_t size)
{
	struct task_struct* task;
	struct mm_struct* mm;
	phys_addr_t pa;
	size_t max;
	size_t count = 0;

	task = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (!task) {
		return false;
	}
	mm = get_task_mm(task);
	if (!mm) {
		return false;
	}
	while (size > 0) {
		pa = gyro_walk_pa(mm, addr);
		max = min(PAGE_SIZE - (addr & (PAGE_SIZE - 1)), min(size, PAGE_SIZE));
		if (!pa) {
			goto none_phy_addr;
		}

		count = gyro_pa_read(pa, buffer, max);
	none_phy_addr:
		size -= max;
		buffer += max;
		addr += max;
	}
	mmput(mm);
	return count;
}

bool gyro_write_mem(pid_t pid, uintptr_t addr, void* buffer, size_t size)
{
	struct task_struct* task;
	struct mm_struct* mm;
	phys_addr_t pa;
	size_t max;
	size_t count = 0;

	task = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (!task) {
		return false;
	}
	mm = get_task_mm(task);
	if (!mm) {
		return false;
	}
	while (size > 0) {
		pa = gyro_walk_pa(mm, addr);
		max = min(PAGE_SIZE - (addr & (PAGE_SIZE - 1)), min(size, PAGE_SIZE));
		if (!pa) {
			goto none_phy_addr;
		}
		count = gyro_pa_write(pa,buffer,max);
	none_phy_addr:
		size -= max;
		buffer += max;
		addr += max;
	}
	mmput(mm);
	return count;
}
