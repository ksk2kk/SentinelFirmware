//! Hardware instruction interception and permission locking for SentinelFirmware
//!
//! This crate provides functionality to intercept dangerous hardware instructions,
//! lock down hardware permissions, and enforce security policies at the hardware level.

#![no_std]

use utils::error::{SentinelError, SentinelResult};
use arch::cpu::CpuInfo;

/// Instruction category
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstructionCategory {
    /// Privileged instructions
    Privileged,
    /// I/O instructions
    Io,
    /// MSR instructions
    Msr,
    /// Debug instructions
    Debug,
    /// System instructions
    System,
    /// Virtualization instructions
    Virtualization,
    /// Security sensitive
    SecuritySensitive,
}

/// Instruction risk level
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    /// Low risk
    Low,
    /// Medium risk
    Medium,
    /// High risk
    High,
    /// Critical risk
    Critical,
}

/// Interception action
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterceptionAction {
    /// Allow the instruction
    Allow,
    /// Block the instruction
    Block,
    /// Log and allow
    LogAndAllow,
    /// Log and block
    LogAndBlock,
    /// Emulate safely
    Emulate,
}

/// Interception policy
#[derive(Debug, Clone, Copy)]
pub struct InterceptionPolicy {
    /// Category
    pub category: InstructionCategory,
    /// Risk level
    pub risk_level: RiskLevel,
    /// Action to take
    pub action: InterceptionAction,
    /// Requires audit
    pub audit: bool,
}

impl Default for InterceptionPolicy {
    fn default() -> Self {
        InterceptionPolicy {
            category: InstructionCategory::Privileged,
            risk_level: RiskLevel::High,
            action: InterceptionAction::LogAndBlock,
            audit: true,
        }
    }
}

/// Dangerous instruction database
pub mod instruction {
    use super::*;

    /// x86_64 dangerous instructions
    #[cfg(target_arch = "x86_64")]
    pub mod x86_64 {
        use super::*;

        /// Dangerous instruction entry
        #[derive(Debug, Clone, Copy)]
        pub struct DangerousInstruction {
            /// Mnemonic
            pub mnemonic: &'static str,
            /// Opcode pattern
            pub opcode: &'static [u8],
            /// Mask for opcode matching
            pub mask: Option<&'static [u8]>,
            /// Category
            pub category: InstructionCategory,
            /// Risk level
            pub risk_level: RiskLevel,
            /// Description
            pub description: &'static str,
        }

        /// Get list of dangerous x86_64 instructions
        pub const fn dangerous_instructions() -> [DangerousInstruction; 40] {
            [
                // Privileged instructions
                DangerousInstruction {
                    mnemonic: "LGDT",
                    opcode: &[0x0F, 0x01, 0x02],
                    mask: None,
                    category: InstructionCategory::Privileged,
                    risk_level: RiskLevel::Critical,
                    description: "Load Global Descriptor Table Register - can modify memory segmentation",
                },
                DangerousInstruction {
                    mnemonic: "LIDT",
                    opcode: &[0x0F, 0x01, 0x03],
                    mask: None,
                    category: InstructionCategory::Privileged,
                    risk_level: RiskLevel::Critical,
                    description: "Load Interrupt Descriptor Table Register - can redirect interrupts",
                },
                DangerousInstruction {
                    mnemonic: "LLDT",
                    opcode: &[0x0F, 0x00, 0x02],
                    mask: None,
                    category: InstructionCategory::Privileged,
                    risk_level: RiskLevel::High,
                    description: "Load Local Descriptor Table Register",
                },
                DangerousInstruction {
                    mnemonic: "LTR",
                    opcode: &[0x0F, 0x00, 0x03],
                    mask: None,
                    category: InstructionCategory::Privileged,
                    risk_level: RiskLevel::High,
                    description: "Load Task Register",
                },
                DangerousInstruction {
                    mnemonic: "MOV CRn",
                    opcode: &[0x0F, 0x20],
                    mask: Some(&[0xFF, 0xF8]),
                    category: InstructionCategory::Privileged,
                    risk_level: RiskLevel::Critical,
                    description: "Move to/from Control Registers - can disable protection",
                },
                DangerousInstruction {
                    mnemonic: "MOV DRn",
                    opcode: &[0x0F, 0x21],
                    mask: Some(&[0xFF, 0xF8]),
                    category: InstructionCategory::Debug,
                    risk_level: RiskLevel::High,
                    description: "Move to/from Debug Registers - can disable debug protection",
                },
                
                // MSR instructions
                DangerousInstruction {
                    mnemonic: "RDMSR",
                    opcode: &[0x0F, 0x32],
                    mask: None,
                    category: InstructionCategory::Msr,
                    risk_level: RiskLevel::High,
                    description: "Read Model Specific Register - can read sensitive CPU state",
                },
                DangerousInstruction {
                    mnemonic: "WRMSR",
                    opcode: &[0x0F, 0x30],
                    mask: None,
                    category: InstructionCategory::Msr,
                    risk_level: RiskLevel::Critical,
                    description: "Write Model Specific Register - can modify CPU configuration",
                },
                
                // I/O instructions
                DangerousInstruction {
                    mnemonic: "IN",
                    opcode: &[0xE4],
                    mask: None,
                    category: InstructionCategory::Io,
                    risk_level: RiskLevel::Medium,
                    description: "Input from I/O port (byte)",
                },
                DangerousInstruction {
                    mnemonic: "IN",
                    opcode: &[0xE5],
                    mask: None,
                    category: InstructionCategory::Io,
                    risk_level: RiskLevel::Medium,
                    description: "Input from I/O port (word/dword)",
                },
                DangerousInstruction {
                    mnemonic: "OUT",
                    opcode: &[0xE6],
                    mask: None,
                    category: InstructionCategory::Io,
                    risk_level: RiskLevel::Medium,
                    description: "Output to I/O port (byte)",
                },
                DangerousInstruction {
                    mnemonic: "OUT",
                    opcode: &[0xE7],
                    mask: None,
                    category: InstructionCategory::Io,
                    risk_level: RiskLevel::Medium,
                    description: "Output to I/O port (word/dword)",
                },
                DangerousInstruction {
                    mnemonic: "INSB/INSW/INSD",
                    opcode: &[0x6C],
                    mask: None,
                    category: InstructionCategory::Io,
                    risk_level: RiskLevel::High,
                    description: "Input string from I/O port",
                },
                DangerousInstruction {
                    mnemonic: "OUTSB/OUTSW/OUTSD",
                    opcode: &[0x6E],
                    mask: None,
                    category: InstructionCategory::Io,
                    risk_level: RiskLevel::High,
                    description: "Output string to I/O port",
                },
                
                // System instructions
                DangerousInstruction {
                    mnemonic: "HLT",
                    opcode: &[0xF4],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::Medium,
                    description: "Halt processor",
                },
                DangerousInstruction {
                    mnemonic: "CLI",
                    opcode: &[0xFA],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::High,
                    description: "Clear Interrupt Flag - can disable interrupts",
                },
                DangerousInstruction {
                    mnemonic: "STI",
                    opcode: &[0xFB],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::Low,
                    description: "Set Interrupt Flag",
                },
                DangerousInstruction {
                    mnemonic: "INVD",
                    opcode: &[0x0F, 0x08],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::Critical,
                    description: "Invalidate Cache without writeback - can cause data loss",
                },
                DangerousInstruction {
                    mnemonic: "WBINVD",
                    opcode: &[0x0F, 0x09],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::High,
                    description: "Writeback and Invalidate Cache",
                },
                DangerousInstruction {
                    mnemonic: "INVPCID",
                    opcode: &[0x66, 0x0F, 0x38, 0x82],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::High,
                    description: "Invalidate Process-Context Identifier",
                },
                
                // Virtualization instructions
                DangerousInstruction {
                    mnemonic: "VMXON",
                    opcode: &[0xF3, 0x0F, 0x01, 0xC4],
                    mask: None,
                    category: InstructionCategory::Virtualization,
                    risk_level: RiskLevel::Critical,
                    description: "Enter VMX root operation - can enable hypervisor",
                },
                DangerousInstruction {
                    mnemonic: "VMXOFF",
                    opcode: &[0x0F, 0x01, 0xC4],
                    mask: None,
                    category: InstructionCategory::Virtualization,
                    risk_level: RiskLevel::Critical,
                    description: "Leave VMX root operation",
                },
                DangerousInstruction {
                    mnemonic: "VMLAUNCH",
                    opcode: &[0x0F, 0x01, 0xC2],
                    mask: None,
                    category: InstructionCategory::Virtualization,
                    risk_level: RiskLevel::Critical,
                    description: "Launch virtual machine",
                },
                DangerousInstruction {
                    mnemonic: "VMRESUME",
                    opcode: &[0x0F, 0x01, 0xC3],
                    mask: None,
                    category: InstructionCategory::Virtualization,
                    risk_level: RiskLevel::Critical,
                    description: "Resume virtual machine",
                },
                
                // Security sensitive instructions
                DangerousInstruction {
                    mnemonic: "SLDT",
                    opcode: &[0x0F, 0x00, 0x00],
                    mask: Some(&[0xFF, 0xF8]),
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Store Local Descriptor Table Register - can be used for fingerprinting",
                },
                DangerousInstruction {
                    mnemonic: "STR",
                    opcode: &[0x0F, 0x00, 0x01],
                    mask: Some(&[0xFF, 0xF8]),
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Store Task Register - can be used for fingerprinting",
                },
                DangerousInstruction {
                    mnemonic: "SGDT",
                    opcode: &[0x0F, 0x01, 0x00],
                    mask: None,
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Store Global Descriptor Table Register - can leak memory layout",
                },
                DangerousInstruction {
                    mnemonic: "SIDT",
                    opcode: &[0x0F, 0x01, 0x01],
                    mask: None,
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Store Interrupt Descriptor Table Register - can leak memory layout",
                },
                DangerousInstruction {
                    mnemonic: "SMSW",
                    opcode: &[0x0F, 0x01, 0x04],
                    mask: Some(&[0xFF, 0xF8]),
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Store Machine Status Word - can leak CPU state",
                },
                
                // SMM instructions
                DangerousInstruction {
                    mnemonic: "RSM",
                    opcode: &[0x0F, 0xAA],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::Critical,
                    description: "Resume from System Management Mode - can exit SMM",
                },
                
                // Other sensitive instructions
                DangerousInstruction {
                    mnemonic: "XSETBV",
                    opcode: &[0x0F, 0x01, 0xD1],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::Critical,
                    description: "Extended Control Register Set - can enable AVX-512, MPX, etc.",
                },
                DangerousInstruction {
                    mnemonic: "CLTS",
                    opcode: &[0x0F, 0x06],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::Low,
                    description: "Clear Task Switched Flag",
                },
                DangerousInstruction {
                    mnemonic: "LMSW",
                    opcode: &[0x0F, 0x01, 0x06],
                    mask: Some(&[0xFF, 0xF8]),
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::Medium,
                    description: "Load Machine Status Word",
                },
                DangerousInstruction {
                    mnemonic: "WRPKRU",
                    opcode: &[0x0F, 0x01, 0xEF],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::High,
                    description: "Write Protection Key Rights for User Pages",
                },
                DangerousInstruction {
                    mnemonic: "RDPKRU",
                    opcode: &[0x0F, 0x01, 0xEE],
                    mask: None,
                    category: InstructionCategory::System,
                    risk_level: RiskLevel::Low,
                    description: "Read Protection Key Rights for User Pages",
                },
                
                // CPUID can be used for fingerprinting
                DangerousInstruction {
                    mnemonic: "CPUID",
                    opcode: &[0x0F, 0xA2],
                    mask: None,
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "CPU Identification - can be used for fingerprinting",
                },
                
                // RDTSC can be used for timing attacks
                DangerousInstruction {
                    mnemonic: "RDTSC",
                    opcode: &[0x0F, 0x31],
                    mask: None,
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Read Time-Stamp Counter - can be used for timing attacks",
                },
                DangerousInstruction {
                    mnemonic: "RDTSCP",
                    opcode: &[0x0F, 0x01, 0xF9],
                    mask: None,
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Read Time-Stamp Counter and Processor ID",
                },
                
                // RDRAND/RDSEED can be used to exhaust entropy
                DangerousInstruction {
                    mnemonic: "RDRAND",
                    opcode: &[0x0F, 0xC7, 0xF0],
                    mask: Some(&[0xFF, 0xF8, 0xF8]),
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Read Random Number",
                },
                DangerousInstruction {
                    mnemonic: "RDSEED",
                    opcode: &[0x0F, 0xC7, 0xF8],
                    mask: Some(&[0xFF, 0xF8, 0xF8]),
                    category: InstructionCategory::SecuritySensitive,
                    risk_level: RiskLevel::Low,
                    description: "Read Random SEED",
                },
            ]
        }
    }

    /// ARM64 dangerous instructions
    #[cfg(target_arch = "aarch64")]
    pub mod aarch64 {
        use super::*;

        /// Get list of dangerous ARM64 instructions
        pub const fn dangerous_instructions() -> [(); 0] {
            []
        }
    }

    /// Instruction interceptor
    pub struct InstructionInterceptor {
        /// Policies
        policies: [Option<InterceptionPolicy>; 8],
        /// Policy count
        policy_count: usize,
        /// Is locked
        locked: bool,
    }

    impl InstructionInterceptor {
        /// Create a new instruction interceptor
        pub const fn new() -> Self {
            InstructionInterceptor {
                policies: [const { None }; 8],
                policy_count: 0,
                locked: false,
            }
        }

        /// Set default policies
        pub fn set_default_policies(&mut self) {
            // Block critical instructions
            let _ = self.add_policy(InterceptionPolicy {
                category: InstructionCategory::Privileged,
                risk_level: RiskLevel::Critical,
                action: InterceptionAction::LogAndBlock,
                audit: true,
            });

            // Block MSR writes
            let _ = self.add_policy(InterceptionPolicy {
                category: InstructionCategory::Msr,
                risk_level: RiskLevel::Critical,
                action: InterceptionAction::LogAndBlock,
                audit: true,
            });

            // Log virtualization instructions
            let _ = self.add_policy(InterceptionPolicy {
                category: InstructionCategory::Virtualization,
                risk_level: RiskLevel::Critical,
                action: InterceptionAction::LogAndBlock,
                audit: true,
            });

            // Log I/O instructions
            let _ = self.add_policy(InterceptionPolicy {
                category: InstructionCategory::Io,
                risk_level: RiskLevel::Medium,
                action: InterceptionAction::LogAndAllow,
                audit: true,
            });
        }

        /// Add a policy
        pub fn add_policy(&mut self, policy: InterceptionPolicy) -> SentinelResult<()> {
            if self.locked {
                return Err(SentinelError::HardwareAccessDenied);
            }

            if self.policy_count >= self.policies.len() {
                return Err(SentinelError::InvalidParameter);
            }

            self.policies[self.policy_count] = Some(policy);
            self.policy_count += 1;

            Ok(())
        }

        /// Get policy for category and risk level
        pub fn get_policy(
            &self,
            category: InstructionCategory,
            risk_level: RiskLevel,
        ) -> Option<&InterceptionPolicy> {
            for i in 0..self.policy_count {
                if let Some(policy) = &self.policies[i] {
                    if policy.category == category && policy.risk_level <= risk_level {
                        return Some(policy);
                    }
                }
            }
            None
        }

        /// Lock the interceptor (policies cannot be changed)
        pub fn lock(&mut self) {
            self.locked = true;
        }

        /// Check if locked
        pub fn is_locked(&self) -> bool {
            self.locked
        }

        /// Check if instruction is dangerous
        #[cfg(target_arch = "x86_64")]
        pub fn is_dangerous(&self, opcode: &[u8]) -> Option<x86_64::DangerousInstruction> {
            let dangerous = x86_64::dangerous_instructions();
            
            for instr in dangerous {
                if self.matches_opcode(opcode, instr.opcode, instr.mask) {
                    return Some(instr);
                }
            }
            None
        }

        /// Match opcode with optional mask
        fn matches_opcode(&self, opcode: &[u8], pattern: &[u8], mask: Option<&[u8]>) -> bool {
            if opcode.len() < pattern.len() {
                return false;
            }

            match mask {
                Some(m) => {
                    if m.len() != pattern.len() {
                        return false;
                    }
                    for i in 0..pattern.len() {
                        if (opcode[i] & m[i]) != pattern[i] {
                            return false;
                        }
                    }
                    true
                }
                None => {
                    for i in 0..pattern.len() {
                        if opcode[i] != pattern[i] {
                            return false;
                        }
                    }
                    true
                }
            }
        }
    }
}

/// System call interception
pub mod syscall {
    use super::*;

    /// System call entry
    #[derive(Debug, Clone, Copy)]
    pub struct SyscallEntry {
        /// System call number
        pub number: u64,
        /// Name
        pub name: &'static str,
        /// Risk level
        pub risk_level: RiskLevel,
        /// Description
        pub description: &'static str,
    }

    /// System call interceptor
    pub struct SyscallInterceptor {
        /// Sensitive system calls
        sensitive_syscalls: [Option<SyscallEntry>; 64],
        /// Count
        count: usize,
        /// Is locked
        locked: bool,
    }

    impl SyscallInterceptor {
        /// Create a new system call interceptor
        pub const fn new() -> Self {
            SyscallInterceptor {
                sensitive_syscalls: [const { None }; 64],
                count: 0,
                locked: false,
            }
        }

        /// Initialize with default sensitive system calls
        pub fn init_defaults(&mut self) {
            // Memory manipulation
            let _ = self.add_sensitive(SyscallEntry {
                number: 9,
                name: "mmap",
                risk_level: RiskLevel::Medium,
                description: "Map memory - can create executable mappings",
            });

            let _ = self.add_sensitive(SyscallEntry {
                number: 10,
                name: "mprotect",
                risk_level: RiskLevel::High,
                description: "Change memory protection - can make memory executable",
            });

            let _ = self.add_sensitive(SyscallEntry {
                number: 11,
                name: "munmap",
                risk_level: RiskLevel::Low,
                description: "Unmap memory",
            });

            // Process manipulation
            let _ = self.add_sensitive(SyscallEntry {
                number: 56,
                name: "clone",
                risk_level: RiskLevel::Medium,
                description: "Create child process - can be used for injection",
            });

            let _ = self.add_sensitive(SyscallEntry {
                number: 59,
                name: "execve",
                risk_level: RiskLevel::High,
                description: "Execute program - can be used to run malicious code",
            });

            // Module loading
            let _ = self.add_sensitive(SyscallEntry {
                number: 175,
                name: "init_module",
                risk_level: RiskLevel::Critical,
                description: "Load kernel module - can execute code in kernel",
            });

            let _ = self.add_sensitive(SyscallEntry {
                number: 176,
                name: "delete_module",
                risk_level: RiskLevel::High,
                description: "Unload kernel module",
            });

            // I/O
            let _ = self.add_sensitive(SyscallEntry {
                number: 16,
                name: "ioctl",
                risk_level: RiskLevel::High,
                description: "Device I/O control - can access hardware directly",
            });

            let _ = self.add_sensitive(SyscallEntry {
                number: 29,
                name: "iopl",
                risk_level: RiskLevel::Critical,
                description: "Set I/O privilege level - can access all ports",
            });

            let _ = self.add_sensitive(SyscallEntry {
                number: 173,
                name: "ioperm",
                risk_level: RiskLevel::High,
                description: "Set I/O port permissions",
            });

            // Debugging
            let _ = self.add_sensitive(SyscallEntry {
                number: 101,
                name: "ptrace",
                risk_level: RiskLevel::Critical,
                description: "Process trace - can modify running processes",
            });

            // Performance monitoring
            let _ = self.add_sensitive(SyscallEntry {
                number: 298,
                name: "perf_event_open",
                risk_level: RiskLevel::Medium,
                description: "Performance event - can be used for side-channel attacks",
            });
        }

        /// Add a sensitive system call
        pub fn add_sensitive(&mut self, entry: SyscallEntry) -> SentinelResult<()> {
            if self.locked {
                return Err(SentinelError::HardwareAccessDenied);
            }

            if self.count >= self.sensitive_syscalls.len() {
                return Err(SentinelError::InvalidParameter);
            }

            self.sensitive_syscalls[self.count] = Some(entry);
            self.count += 1;

            Ok(())
        }

        /// Check if system call is sensitive
        pub fn is_sensitive(&self, syscall_number: u64) -> Option<&SyscallEntry> {
            for i in 0..self.count {
                if let Some(entry) = &self.sensitive_syscalls[i] {
                    if entry.number == syscall_number {
                        return Some(entry);
                    }
                }
            }
            None
        }

        /// Lock the interceptor
        pub fn lock(&mut self) {
            self.locked = true;
        }

        /// Check if locked
        pub fn is_locked(&self) -> bool {
            self.locked
        }
    }
}

/// Hardware permission management
pub mod permission {
    use super::*;

    /// Hardware resource
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HardwareResource {
        /// CPU control registers
        ControlRegisters,
        /// Debug registers
        DebugRegisters,
        /// Model specific registers
        MsrRegisters,
        /// I/O ports
        IoPorts,
        /// Memory mapped I/O
        Mmio,
        /// Interrupt controller
        InterruptController,
        /// DMA controller
        DmaController,
        /// PCI configuration space
        PciConfig,
        /// System management mode
        SystemManagementMode,
        /// Virtualization extensions
        Virtualization,
        /// Performance monitoring
        PerformanceMonitoring,
    }

    /// Permission level
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum PermissionLevel {
        /// No access
        None,
        /// Read only
        Read,
        /// Read and write
        ReadWrite,
        /// Full access
        Full,
    }

    /// Permission entry
    #[derive(Debug, Clone, Copy)]
    pub struct PermissionEntry {
        /// Resource
        pub resource: HardwareResource,
        /// Permission level
        pub level: PermissionLevel,
        /// Is locked
        pub locked: bool,
    }

    /// Hardware permission manager
    pub struct PermissionManager {
        /// Permissions
        permissions: [Option<PermissionEntry>; 16],
        /// Count
        count: usize,
        /// Global lock
        global_lock: bool,
    }

    impl PermissionManager {
        /// Create a new permission manager
        pub const fn new() -> Self {
            PermissionManager {
                permissions: [const { None }; 16],
                count: 0,
                global_lock: false,
            }
        }

        /// Set default secure permissions
        pub fn set_secure_defaults(&mut self) {
            // Restrict most sensitive resources
            let _ = self.set_permission(HardwareResource::ControlRegisters, PermissionLevel::Read, true);
            let _ = self.set_permission(HardwareResource::DebugRegisters, PermissionLevel::None, true);
            let _ = self.set_permission(HardwareResource::MsrRegisters, PermissionLevel::Read, true);
            let _ = self.set_permission(HardwareResource::IoPorts, PermissionLevel::None, true);
            let _ = self.set_permission(HardwareResource::SystemManagementMode, PermissionLevel::None, true);
            let _ = self.set_permission(HardwareResource::Virtualization, PermissionLevel::None, true);
            let _ = self.set_permission(HardwareResource::PerformanceMonitoring, PermissionLevel::Read, true);
        }

        /// Set permission for a resource
        pub fn set_permission(
            &mut self,
            resource: HardwareResource,
            level: PermissionLevel,
            locked: bool,
        ) -> SentinelResult<()> {
            if self.global_lock {
                return Err(SentinelError::HardwareAccessDenied);
            }

            // Check if already exists
            for i in 0..self.count {
                if let Some(entry) = &mut self.permissions[i] {
                    if entry.resource == resource {
                        if entry.locked {
                            return Err(SentinelError::PermissionLockFailed);
                        }
                        entry.level = level;
                        entry.locked = locked;
                        return Ok(());
                    }
                }
            }

            // Add new entry
            if self.count >= self.permissions.len() {
                return Err(SentinelError::InvalidParameter);
            }

            self.permissions[self.count] = Some(PermissionEntry {
                resource,
                level,
                locked,
            });
            self.count += 1;

            Ok(())
        }

        /// Get permission for a resource
        pub fn get_permission(&self, resource: HardwareResource) -> PermissionLevel {
            for i in 0..self.count {
                if let Some(entry) = &self.permissions[i] {
                    if entry.resource == resource {
                        return entry.level;
                    }
                }
            }
            PermissionLevel::None
        }

        /// Check if access is allowed
        pub fn is_allowed(
            &self,
            resource: HardwareResource,
            requested: PermissionLevel,
        ) -> bool {
            let current = self.get_permission(resource);
            current >= requested
        }

        /// Lock a specific permission
        pub fn lock_permission(&mut self, resource: HardwareResource) -> SentinelResult<()> {
            for i in 0..self.count {
                if let Some(entry) = &mut self.permissions[i] {
                    if entry.resource == resource {
                        entry.locked = true;
                        return Ok(());
                    }
                }
            }
            Err(SentinelError::InvalidParameter)
        }

        /// Lock all permissions globally
        pub fn lock_global(&mut self) {
            self.global_lock = true;
        }

        /// Check if globally locked
        pub fn is_globally_locked(&self) -> bool {
            self.global_lock
        }
    }
}

/// System lockdown module
pub mod lockdown {
    use super::*;
    use permission::*;
    use instruction::*;
    use syscall::*;

    /// Lockdown level
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum LockdownLevel {
        /// No lockdown
        None,
        /// Integrity mode (prevent unsigned code)
        Integrity,
        /// Confidentiality mode (also restrict access)
        Confidentiality,
        /// Full lockdown (maximum security)
        Full,
    }

    /// Lockdown manager
    pub struct LockdownManager {
        /// Current lockdown level
        level: LockdownLevel,
        /// Permission manager
        permissions: PermissionManager,
        /// Instruction interceptor
        instruction_interceptor: InstructionInterceptor,
        /// Syscall interceptor
        syscall_interceptor: SyscallInterceptor,
        /// Is locked (cannot change level)
        level_locked: bool,
    }

    impl LockdownManager {
        /// Create a new lockdown manager
        pub const fn new() -> Self {
            LockdownManager {
                level: LockdownLevel::None,
                permissions: PermissionManager::new(),
                instruction_interceptor: InstructionInterceptor::new(),
                syscall_interceptor: SyscallInterceptor::new(),
                level_locked: false,
            }
        }

        /// Set lockdown level
        pub fn set_level(&mut self, level: LockdownLevel) -> SentinelResult<()> {
            if self.level_locked {
                return Err(SentinelError::HardwareAccessDenied);
            }

            self.level = level;

            match level {
                LockdownLevel::None => {
                    // No restrictions
                }
                LockdownLevel::Integrity => {
                    self.apply_integrity_lockdown();
                }
                LockdownLevel::Confidentiality => {
                    self.apply_integrity_lockdown();
                    self.apply_confidentiality_lockdown();
                }
                LockdownLevel::Full => {
                    self.apply_integrity_lockdown();
                    self.apply_confidentiality_lockdown();
                    self.apply_full_lockdown();
                }
            }

            Ok(())
        }

        /// Apply integrity lockdown
        fn apply_integrity_lockdown(&mut self) {
            // Set secure permissions
            self.permissions.set_secure_defaults();

            // Set instruction policies
            self.instruction_interceptor.set_default_policies();

            // Set syscall policies
            self.syscall_interceptor.init_defaults();
        }

        /// Apply confidentiality lockdown
        fn apply_confidentiality_lockdown(&mut self) {
            // Further restrict access
            let _ = self.permissions.set_permission(
                HardwareResource::PerformanceMonitoring,
                PermissionLevel::None,
                true,
            );

            let _ = self.permissions.set_permission(
                HardwareResource::DebugRegisters,
                PermissionLevel::None,
                true,
            );
        }

        /// Apply full lockdown
        fn apply_full_lockdown(&mut self) {
            // Lock everything
            self.permissions.lock_global();
            self.instruction_interceptor.lock();
            self.syscall_interceptor.lock();
        }

        /// Get current lockdown level
        pub fn get_level(&self) -> LockdownLevel {
            self.level
        }

        /// Lock the lockdown level (cannot be changed)
        pub fn lock_level(&mut self) {
            self.level_locked = true;
        }

        /// Check if level is locked
        pub fn is_level_locked(&self) -> bool {
            self.level_locked
        }

        /// Get permission manager reference
        pub fn permissions(&self) -> &PermissionManager {
            &self.permissions
        }

        /// Get instruction interceptor reference
        pub fn instruction_interceptor(&self) -> &InstructionInterceptor {
            &self.instruction_interceptor
        }

        /// Get syscall interceptor reference
        pub fn syscall_interceptor(&self) -> &SyscallInterceptor {
            &self.syscall_interceptor
        }
    }

    /// Lockdown configuration
    #[derive(Debug, Clone, Copy)]
    pub struct LockdownConfig {
        /// Lockdown level
        pub level: LockdownLevel,
        /// Lock level after setting
        pub lock_level: bool,
        /// Restrict MSR access
        pub restrict_msr: bool,
        /// Restrict I/O ports
        pub restrict_io: bool,
        /// Disable debug
        pub disable_debug: bool,
        /// Disable performance monitoring
        pub disable_perfmon: bool,
        /// Disable virtualization
        pub disable_virtualization: bool,
    }

    impl Default for LockdownConfig {
        fn default() -> Self {
            LockdownConfig {
                level: LockdownLevel::Full,
                lock_level: true,
                restrict_msr: true,
                restrict_io: true,
                disable_debug: true,
                disable_perfmon: true,
                disable_virtualization: true,
            }
        }
    }
}

/// Hardware security monitor
pub mod monitor {
    use super::*;

    /// Monitor event type
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MonitorEventType {
        /// Dangerous instruction executed
        DangerousInstruction,
        /// Sensitive system call
        SensitiveSyscall,
        /// Permission violation
        PermissionViolation,
        /// Integrity check failed
        IntegrityFailed,
        /// Policy violation
        PolicyViolation,
        /// Configuration change
        ConfigChange,
    }

    /// Monitor event
    #[derive(Debug, Clone, Copy)]
    pub struct MonitorEvent {
        /// Event type
        pub event_type: MonitorEventType,
        /// Timestamp
        pub timestamp: u64,
        /// Instruction pointer/RIP
        pub rip: u64,
        /// Process ID
        pub pid: u32,
        /// Thread ID
        pub tid: u32,
        /// Event details
        pub details: &'static str,
        /// Severity
        pub severity: RiskLevel,
    }

    /// Hardware security monitor
    pub struct HardwareSecurityMonitor {
        /// Event log
        events: [Option<MonitorEvent>; 128],
        /// Event count
        event_count: usize,
        /// Is monitoring enabled
        enabled: bool,
    }

    impl HardwareSecurityMonitor {
        /// Create a new hardware security monitor
        pub const fn new() -> Self {
            HardwareSecurityMonitor {
                events: [const { None }; 128],
                event_count: 0,
                enabled: true,
            }
        }

        /// Enable monitoring
        pub fn enable(&mut self) {
            self.enabled = true;
        }

        /// Disable monitoring
        pub fn disable(&mut self) {
            self.enabled = false;
        }

        /// Check if enabled
        pub fn is_enabled(&self) -> bool {
            self.enabled
        }

        /// Record an event
        pub fn record_event(&mut self, event: MonitorEvent) -> SentinelResult<()> {
            if !self.enabled {
                return Ok(());
            }

            if self.event_count >= self.events.len() {
                // Circular buffer - overwrite oldest
                self.shift_events();
            }

            self.events[self.event_count] = Some(event);
            self.event_count += 1;

            Ok(())
        }

        /// Shift events (for circular buffer)
        fn shift_events(&mut self) {
            for i in 1..self.events.len() {
                self.events[i - 1] = self.events[i].take();
            }
            self.event_count = self.events.len() - 1;
        }

        /// Get event by index
        pub fn get_event(&self, index: usize) -> Option<&MonitorEvent> {
            self.events.get(index)?.as_ref()
        }

        /// Get event count
        pub fn event_count(&self) -> usize {
            self.event_count
        }

        /// Clear all events
        pub fn clear_events(&mut self) {
            for i in 0..self.event_count {
                self.events[i] = None;
            }
            self.event_count = 0;
        }

        /// Check for critical events
        pub fn has_critical_events(&self) -> bool {
            for i in 0..self.event_count {
                if let Some(event) = &self.events[i] {
                    if event.severity == RiskLevel::Critical {
                        return true;
                    }
                }
            }
            false
        }

        /// Get count of events by severity
        pub fn count_by_severity(&self, severity: RiskLevel) -> usize {
            let mut count = 0;
            for i in 0..self.event_count {
                if let Some(event) = &self.events[i] {
                    if event.severity == severity {
                        count += 1;
                    }
                }
            }
            count
        }
    }
}

/// Main hardware security controller
pub struct HardwareSecurityController {
    /// Lockdown manager
    lockdown: lockdown::LockdownManager,
    /// Security monitor
    monitor: monitor::HardwareSecurityMonitor,
    /// CPU info
    cpu_info: Option<CpuInfo>,
    /// Is initialized
    initialized: bool,
}

impl HardwareSecurityController {
    /// Create a new hardware security controller
    pub const fn new() -> Self {
        HardwareSecurityController {
            lockdown: lockdown::LockdownManager::new(),
            monitor: monitor::HardwareSecurityMonitor::new(),
            cpu_info: None,
            initialized: false,
        }
    }

    /// Initialize the controller
    pub fn init(&mut self, config: lockdown::LockdownConfig) -> SentinelResult<()> {
        // Set lockdown level
        self.lockdown.set_level(config.level)?;

        // Apply additional configuration
        if config.disable_debug {
            let _ = self.lockdown.permissions().get_permission(
                permission::HardwareResource::DebugRegisters,
            );
        }

        // Lock level if configured
        if config.lock_level {
            self.lockdown.lock_level();
        }

        self.initialized = true;

        Ok(())
    }

    /// Set CPU info
    pub fn set_cpu_info(&mut self, cpu_info: CpuInfo) {
        self.cpu_info = Some(cpu_info);
    }

    /// Check if initialized
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Get lockdown manager reference
    pub fn lockdown(&self) -> &lockdown::LockdownManager {
        &self.lockdown
    }

    /// Get monitor reference
    pub fn monitor(&self) -> &monitor::HardwareSecurityMonitor {
        &self.monitor
    }

    /// Get mutable monitor reference
    pub fn monitor_mut(&mut self) -> &mut monitor::HardwareSecurityMonitor {
        &mut self.monitor
    }

    /// Verify a dangerous instruction
    #[cfg(target_arch = "x86_64")]
    pub fn verify_instruction(
        &mut self,
        opcode: &[u8],
        rip: u64,
    ) -> SentinelResult<InterceptionAction> {
        let interceptor = self.lockdown.instruction_interceptor();
        
        if let Some(instr) = interceptor.is_dangerous(opcode) {
            // Get policy for this instruction
            if let Some(policy) = interceptor.get_policy(instr.category, instr.risk_level) {
                // Record event
                let event = monitor::MonitorEvent {
                    event_type: monitor::MonitorEventType::DangerousInstruction,
                    timestamp: utils::time::now(),
                    rip,
                    pid: 0,
                    tid: 0,
                    details: instr.description,
                    severity: instr.risk_level,
                };
                
                let _ = self.monitor.record_event(event);

                return Ok(policy.action);
            }
        }

        Ok(InterceptionAction::Allow)
    }
}
