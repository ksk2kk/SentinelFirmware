//! Cross-architecture abstraction layer for SentinelFirmware
//!
//! This crate provides a unified interface for different CPU architectures
//! (x86_64, ARM64, RISC-V) while maintaining architecture-specific optimizations.

#![no_std]

pub use arch::{init, Architecture};

/// Architecture detection and initialization
pub mod arch {
    use super::*;
    use utils::error::SentinelResult;

    /// Supported CPU architectures
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Architecture {
        X86_64,
        ARM64,
        RiscV64,
        Unknown,
    }

    /// Get the current CPU architecture
    pub fn current() -> Architecture {
        #[cfg(target_arch = "x86_64")]
        {
            Architecture::X86_64
        }
        #[cfg(target_arch = "aarch64")]
        {
            Architecture::ARM64
        }
        #[cfg(target_arch = "riscv64")]
        {
            Architecture::RiscV64
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
        {
            Architecture::Unknown
        }
    }

    /// Initialize architecture-specific features
    pub fn init() -> SentinelResult<()> {
        match current() {
            Architecture::X86_64 => {
                #[cfg(target_arch = "x86_64")]
                {
                    cpu::x86_64::init()?;
                    mmu::x86_64::init()?;
                    interrupts::x86_64::init()?;
                }
                Ok(())
            }
            Architecture::ARM64 => {
                #[cfg(target_arch = "aarch64")]
                {
                    cpu::aarch64::init()?;
                    mmu::aarch64::init()?;
                    interrupts::aarch64::init()?;
                }
                Ok(())
            }
            Architecture::RiscV64 => {
                #[cfg(target_arch = "riscv64")]
                {
                    cpu::riscv64::init()?;
                    mmu::riscv64::init()?;
                    interrupts::riscv64::init()?;
                }
                Ok(())
            }
            Architecture::Unknown => Err(utils::error::SentinelError::UnsupportedArchitecture),
        }
    }
}

/// CPU abstraction module
pub mod cpu {
    use super::*;
    use utils::error::SentinelResult;

    /// CPU information structure
    #[derive(Debug, Clone, Copy)]
    pub struct CpuInfo {
        pub vendor: [u8; 12],
        pub family: u32,
        pub model: u32,
        pub stepping: u8,
        pub features: CpuFeatures,
    }

    /// CPU feature flags
    #[derive(Debug, Clone, Copy, Default)]
    pub struct CpuFeatures {
        pub has_smep: bool,
        pub has_smap: bool,
        pub has_vmx: bool,
        pub has_smx: bool,
        pub has_mpx: bool,
        pub has_pku: bool,
        pub has_ibt: bool,
        pub has_shstk: bool,
    }

    #[cfg(target_arch = "x86_64")]
    pub mod x86_64 {
        use super::*;

        /// CPUID result structure
        #[derive(Debug, Clone, Copy)]
        struct CpuidResult {
            eax: u32,
            ebx: u32,
            ecx: u32,
            edx: u32,
        }

        /// Execute CPUID instruction using core::arch::x86_64::__cpuid
        unsafe fn cpuid(leaf: u32) -> CpuidResult {
            let result = core::arch::x86_64::__cpuid(leaf);
            CpuidResult {
                eax: result.eax,
                ebx: result.ebx,
                ecx: result.ecx,
                edx: result.edx,
            }
        }

        /// Execute CPUID with subleaf
        unsafe fn cpuid_count(leaf: u32, subleaf: u32) -> CpuidResult {
            let result = core::arch::x86_64::__cpuid_count(leaf, subleaf);
            CpuidResult {
                eax: result.eax,
                ebx: result.ebx,
                ecx: result.ecx,
                edx: result.edx,
            }
        }

        /// Initialize x86_64 CPU features
        pub fn init() -> SentinelResult<()> {
            #[cfg(not(feature = "std"))]
            {
                enable_write_protection();
                enable_smep_if_available();
                enable_smap_if_available();
            }
            #[cfg(feature = "std")]
            {
                utils::info!("ARCH", "Running in user mode - skipping privileged operations");
            }
            Ok(())
        }

        /// Enable write protection (CR0.WP) - only for no_std/firmware mode
        #[cfg(not(feature = "std"))]
        fn enable_write_protection() {
            unsafe {
                let cr0: u64;
                core::arch::asm!(
                    "mov {}, cr0",
                    out(reg) cr0,
                    options(nomem, nostack)
                );

                let wp_bit = 1u64 << 16;
                if (cr0 & wp_bit) == 0 {
                    let new_cr0 = cr0 | wp_bit;
                    core::arch::asm!(
                        "mov cr0, {}",
                        in(reg) new_cr0,
                        options(nomem, nostack)
                    );
                }
            }
        }

        /// Enable Supervisor Mode Execution Prevention (SMEP) if available - only for no_std/firmware mode
        #[cfg(not(feature = "std"))]
        fn enable_smep_if_available() {
            if has_cpuid_feature(7, 0, 7) {
                unsafe {
                    let cr4: u64;
                    core::arch::asm!(
                        "mov {}, cr4",
                        out(reg) cr4,
                        options(nomem, nostack)
                    );

                    let smep_bit = 1u64 << 20;
                    if (cr4 & smep_bit) == 0 {
                        let new_cr4 = cr4 | smep_bit;
                        core::arch::asm!(
                            "mov cr4, {}",
                            in(reg) new_cr4,
                            options(nomem, nostack)
                        );
                    }
                }
            }
        }

        /// Enable Supervisor Mode Access Prevention (SMAP) if available - only for no_std/firmware mode
        #[cfg(not(feature = "std"))]
        fn enable_smap_if_available() {
            if has_cpuid_feature(7, 0, 20) {
                unsafe {
                    let cr4: u64;
                    core::arch::asm!(
                        "mov {}, cr4",
                        out(reg) cr4,
                        options(nomem, nostack)
                    );

                    let smap_bit = 1u64 << 21;
                    if (cr4 & smap_bit) == 0 {
                        let new_cr4 = cr4 | smap_bit;
                        core::arch::asm!(
                            "mov cr4, {}",
                            in(reg) new_cr4,
                            options(nomem, nostack)
                        );
                    }
                }
            }
        }

        /// Check for CPUID feature in EBX
        fn has_cpuid_feature(leaf: u32, subleaf: u32, bit: u32) -> bool {
            unsafe {
                let result = cpuid_count(leaf, subleaf);
                (result.ebx & (1u32 << bit)) != 0
            }
        }

        /// Get CPU information
        pub fn get_cpu_info() -> CpuInfo {
            let vendor = get_vendor_string();
            let (family, model, stepping) = get_family_model_stepping();
            let features = get_cpu_features();

            CpuInfo {
                vendor,
                family,
                model,
                stepping,
                features,
            }
        }

        /// Get CPU vendor string
        fn get_vendor_string() -> [u8; 12] {
            unsafe {
                let result = cpuid(0);
                let mut vendor = [0u8; 12];

                // Vendor string is in ebx, edx, ecx
                vendor[0..4].copy_from_slice(&result.ebx.to_ne_bytes());
                vendor[4..8].copy_from_slice(&result.edx.to_ne_bytes());
                vendor[8..12].copy_from_slice(&result.ecx.to_ne_bytes());

                vendor
            }
        }

        /// Get CPU family, model and stepping
        fn get_family_model_stepping() -> (u32, u32, u8) {
            unsafe {
                let result = cpuid(1);
                let stepping = (result.eax & 0x0F) as u8;
                let base_model = ((result.eax >> 4) & 0x0F) as u32;
                let ext_model = ((result.eax >> 16) & 0x0F) as u32;
                let base_family = ((result.eax >> 8) & 0x0F) as u32;
                let ext_family = ((result.eax >> 20) & 0xFF) as u32;

                // Calculate actual family
                let actual_family = if base_family == 0xF {
                    base_family + ext_family
                } else {
                    base_family
                };

                // Calculate actual model
                let full_model = if base_family == 6 || base_family == 15 {
                    base_model | (ext_model << 4)
                } else {
                    base_model
                };

                (actual_family, full_model, stepping)
            }
        }

        /// Get CPU features
        fn get_cpu_features() -> CpuFeatures {
            let mut features = CpuFeatures::default();

            #[cfg(target_arch = "x86_64")]
            {
                // Check for SMEP (bit 7 of EBX in leaf 7)
                features.has_smep = has_cpuid_feature(7, 0, 7);

                // Check for SMAP (bit 20 of EBX in leaf 7)
                features.has_smap = has_cpuid_feature(7, 0, 20);

                // Check for VMX (bit 5 of ECX in leaf 1)
                unsafe {
                    let result = cpuid(1);
                    features.has_vmx = (result.ecx & (1u32 << 5)) != 0;

                    // Check for SMX (bit 6 of ECX in leaf 1)
                    features.has_smx = (result.ecx & (1u32 << 6)) != 0;
                }
            }

            features
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub mod aarch64 {
        use super::*;

        /// Initialize ARM64 CPU features
        pub fn init() -> SentinelResult<()> {
            Ok(())
        }

        /// Get CPU information for ARM64
        pub fn get_cpu_info() -> CpuInfo {
            CpuInfo {
                vendor: *b"ARM64\0\0\0\0\0\0\0",
                family: 0,
                model: 0,
                stepping: 0,
                features: CpuFeatures::default(),
            }
        }
    }

    #[cfg(target_arch = "riscv64")]
    pub mod riscv64 {
        use super::*;

        /// Initialize RISC-V CPU features
        pub fn init() -> SentinelResult<()> {
            Ok(())
        }

        /// Get CPU information for RISC-V
        pub fn get_cpu_info() -> CpuInfo {
            CpuInfo {
                vendor: *b"RISC-V\0\0\0\0\0",
                family: 0,
                model: 0,
                stepping: 0,
                features: CpuFeatures::default(),
            }
        }
    }
}

/// MMU abstraction module
pub mod mmu {
    use super::*;
    use utils::error::SentinelResult;

    /// Page table entry flags
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PageFlags {
        pub present: bool,
        pub writable: bool,
        pub user_accessible: bool,
        pub execute_disable: bool,
        pub global: bool,
    }

    impl Default for PageFlags {
        fn default() -> Self {
            PageFlags {
                present: true,
                writable: false,
                user_accessible: false,
                execute_disable: true,
                global: false,
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub mod x86_64 {
        use super::*;

        /// Initialize MMU for x86_64
        pub fn init() -> SentinelResult<()> {
            #[cfg(not(feature = "std"))]
            {
                enable_nxe_bit();
            }
            Ok(())
        }

        /// Enable No-Execute (NX) bit using raw MSR instructions - only for no_std/firmware mode
        #[cfg(not(feature = "std"))]
        fn enable_nxe_bit() {
            const EFER: u32 = 0xC0000080;
            const NXE_BIT: u64 = 1 << 11;

            unsafe {
                // Read EFER MSR using rdmsr instruction
                let low: u32;
                let high: u32;

                core::arch::asm!(
                    "rdmsr",
                    in("ecx") EFER,
                    out("eax") low,
                    out("edx") high,
                    options(nomem, nostack)
                );

                let value = ((high as u64) << 32) | (low as u64);

                // Set NXE bit if not already set
                if (value & NXE_BIT) == 0 {
                    let new_value = value | NXE_BIT;
                    let new_low = new_value as u32;
                    let new_high = (new_value >> 32) as u32;

                    core::arch::asm!(
                        "wrmsr",
                        in("ecx") EFER,
                        in("eax") new_low,
                        in("edx") new_high,
                        options(nomem, nostack)
                    );
                }
            }
        }

        /// Convert PageFlags to x86_64 flags
        pub fn convert_flags(flags: PageFlags) -> u64 {
            let mut pt_flags = 0u64;

            if flags.present {
                pt_flags |= 1 << 0;
            }
            if flags.writable {
                pt_flags |= 1 << 1;
            }
            if flags.user_accessible {
                pt_flags |= 1 << 2;
            }
            if flags.execute_disable {
                pt_flags |= 1u64 << 63;
            }
            if flags.global {
                pt_flags |= 1 << 8;
            }

            pt_flags
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub mod aarch64 {
        use super::*;

        /// Initialize MMU for ARM64
        pub fn init() -> SentinelResult<()> {
            Ok(())
        }
    }

    #[cfg(target_arch = "riscv64")]
    pub mod riscv64 {
        use super::*;

        /// Initialize MMU for RISC-V
        pub fn init() -> SentinelResult<()> {
            Ok(())
        }
    }
}

/// Interrupts abstraction module
pub mod interrupts {
    use super::*;
    use utils::error::SentinelResult;

    /// Interrupt descriptor
    #[derive(Debug, Clone, Copy)]
    pub struct InterruptDescriptor {
        pub vector: u8,
        pub handler: *const (),
        pub privilege_level: u8,
        pub present: bool,
    }

    #[cfg(target_arch = "x86_64")]
    pub mod x86_64 {
        use super::*;

        /// Initialize interrupts for x86_64
        pub fn init() -> SentinelResult<()> {
            Ok(())
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub mod aarch64 {
        use super::*;

        /// Initialize interrupts for ARM64
        pub fn init() -> SentinelResult<()> {
            Ok(())
        }
    }

    #[cfg(target_arch = "riscv64")]
    pub mod riscv64 {
        use super::*;

        /// Initialize interrupts for RISC-V
        pub fn init() -> SentinelResult<()> {
            Ok(())
        }
    }
}

/// Registers abstraction module
pub mod registers {
    use super::*;

    /// Control register access trait
    pub trait ControlRegisters {
        /// Read control register
        unsafe fn read_cr0() -> u64;
        /// Write control register
        unsafe fn write_cr0(value: u64);
        /// Read control register
        unsafe fn read_cr3() -> u64;
        /// Write control register
        unsafe fn write_cr3(value: u64);
        /// Read control register
        unsafe fn read_cr4() -> u64;
        /// Write control register
        unsafe fn write_cr4(value: u64);
    }

    #[cfg(target_arch = "x86_64")]
    impl ControlRegisters for () {
        unsafe fn read_cr0() -> u64 {
            let value: u64;
            unsafe {
                core::arch::asm!(
                    "mov {}, cr0",
                    out(reg) value,
                    options(nomem, nostack)
                );
            }
            value
        }

        unsafe fn write_cr0(value: u64) {
            unsafe {
                core::arch::asm!(
                    "mov cr0, {}",
                    in(reg) value,
                    options(nomem, nostack)
                );
            }
        }

        unsafe fn read_cr3() -> u64 {
            let value: u64;
            unsafe {
                core::arch::asm!(
                    "mov {}, cr3",
                    out(reg) value,
                    options(nomem, nostack)
                );
            }
            value
        }

        unsafe fn write_cr3(value: u64) {
            unsafe {
                core::arch::asm!(
                    "mov cr3, {}",
                    in(reg) value,
                    options(nomem, nostack)
                );
            }
        }

        unsafe fn read_cr4() -> u64 {
            let value: u64;
            unsafe {
                core::arch::asm!(
                    "mov {}, cr4",
                    out(reg) value,
                    options(nomem, nostack)
                );
            }
            value
        }

        unsafe fn write_cr4(value: u64) {
            unsafe {
                core::arch::asm!(
                    "mov cr4, {}",
                    in(reg) value,
                    options(nomem, nostack)
                );
            }
        }
    }

    /// Model Specific Register (MSR) access
    #[cfg(target_arch = "x86_64")]
    pub mod msr {
        /// Read MSR
        pub unsafe fn read_msr(msr: u32) -> u64 {
            let low: u32;
            let high: u32;

            unsafe {
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") msr,
                    out("eax") low,
                    out("edx") high,
                    options(nomem, nostack)
                );
            }

            ((high as u64) << 32) | (low as u64)
        }

        /// Write MSR
        pub unsafe fn write_msr(msr: u32, value: u64) {
            let low = value as u32;
            let high = (value >> 32) as u32;

            unsafe {
                core::arch::asm!(
                    "wrmsr",
                    in("ecx") msr,
                    in("eax") low,
                    in("edx") high,
                    options(nomem, nostack)
                );
            }
        }

        /// Common MSR values
        pub const IA32_EFER: u32 = 0xC0000080;
        pub const IA32_STAR: u32 = 0xC0000081;
        pub const IA32_LSTAR: u32 = 0xC0000082;
        pub const IA32_FMASK: u32 = 0xC0000084;
        pub const IA32_FS_BASE: u32 = 0xC0000100;
        pub const IA32_GS_BASE: u32 = 0xC0000101;
        pub const IA32_KERNEL_GS_BASE: u32 = 0xC0000102;
        pub const IA32_SYSENTER_CS: u32 = 0x174;
        pub const IA32_SYSENTER_ESP: u32 = 0x175;
        pub const IA32_SYSENTER_EIP: u32 = 0x176;
    }
}
