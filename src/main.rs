//! SentinelFirmware - Cross-architecture secure firmware runtime
//!
//! A hardware-level security tool that provides:
//! - Trusted boot chain verification
//! - System integrity monitoring
//! - Firmware vulnerability scanning
//! - Dangerous instruction interception
//! - Hardware permission locking

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(feature = "std"), no_main)]

#[cfg(feature = "std")]
fn main() {
    use sentinel_firmware::SentinelFirmware;
    
    println!("========================================");
    println!("  SentinelFirmware v0.1.0");
    println!("  Cross-architecture Secure Firmware");
    println!("========================================");
    println!();

    // Initialize SentinelFirmware
    let mut firmware = SentinelFirmware::new();
    
    println!("[*] Initializing SentinelFirmware...");
    match firmware.init() {
        Ok(_) => println!("[+] SentinelFirmware initialized successfully"),
        Err(e) => {
            println!("[-] Initialization failed: {:?}", e);
            return;
        }
    }

    println!();
    println!("[*] Architecture Information:");
    println!("    - Current: {:?}", firmware.current_architecture());
    println!();

    // Run security checks
    println!("[*] Running security checks...");
    
    // Check CPU features
    if let Some(cpu_info) = firmware.cpu_info() {
        println!();
        println!("[*] CPU Information:");
        
        let vendor_str = String::from_utf8_lossy(&cpu_info.vendor);
        let vendor_clean: String = vendor_str.chars().filter(|c| c.is_ascii_graphic() || c.is_ascii_whitespace()).collect();
        println!("    - Vendor: {}", if vendor_clean.trim().is_empty() { "Unknown" } else { vendor_clean.trim() });
        
        println!("    - Model: {}", cpu_info.model);
        println!("    - Stepping: {}", cpu_info.stepping);
        println!();
        println!("[*] CPU Security Features:");
        println!("    - SMEP: {}", if cpu_info.features.has_smep { "Enabled" } else { "Not Available" });
        println!("    - SMAP: {}", if cpu_info.features.has_smap { "Enabled" } else { "Not Available" });
        println!("    - VMX: {}", if cpu_info.features.has_vmx { "Available" } else { "Not Available" });
    }

    println!();
    println!("[*] Scanning for vulnerabilities...");
    
    // Run vulnerability scan
    match firmware.scan_vulnerabilities() {
        Ok(result) => {
            println!();
            println!("[*] Vulnerability Scan Results:");
            println!("    - Total Findings: {}", result.total_vulnerabilities);
            println!("    - Critical: {}", result.critical_count);
            println!("    - High: {}", result.high_count);
            println!("    - Medium: {}", result.medium_count);
            println!("    - Low: {}", result.low_count);

            if result.has_high_risk() {
                println!();
                println!("[-] WARNING: High-risk vulnerabilities detected!");
                println!();
                
                // Show details of findings
                for i in 0..result.total_vulnerabilities {
                    if let Some(finding) = &result.findings[i] {
                        println!("[!] {} ({:?}):", finding.name, finding.severity);
                        println!("    CVE: {}", finding.cve_id);
                        println!("    Status: {:?}", finding.status);
                        println!("    Description: {}", finding.description);
                        println!();
                    }
                }
            } else {
                println!();
                println!("[+] No high-risk vulnerabilities found");
            }
        }
        Err(e) => {
            println!("[-] Vulnerability scan failed: {:?}", e);
        }
    }

    // Apply security lockdown
    println!();
    println!("[*] Applying security lockdown...");
    
    match firmware.apply_lockdown() {
        Ok(_) => {
            println!("[+] Security lockdown applied successfully");
        }
        Err(e) => {
            println!("[-] Lockdown failed: {:?}", e);
        }
    }

    // Final status
    println!();
    println!("========================================");
    println!("[*] SentinelFirmware Status:");
    println!("    - Initialized: {}", if firmware.is_initialized() { "Yes" } else { "No" });
    println!("    - Locked Down: {}", if firmware.is_locked_down() { "Yes" } else { "No" });
    println!("========================================");
    println!();
    println!("[*] SentinelFirmware is now active and protecting your system");
    println!();
    println!("[*] Press Enter to exit...");
    
    let mut input = String::new();
    let _ = std::io::stdin().read_line(&mut input);
}

#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// Main SentinelFirmware entry point (for no_std)
#[cfg(not(feature = "std"))]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    // Initialize hardware
    arch::init().ok();
    
    // Initialize SentinelFirmware
    let mut firmware = sentinel_firmware::SentinelFirmware::new();
    firmware.init().ok();
    
    // Apply security lockdown
    firmware.apply_lockdown().ok();
    
    // Enter infinite loop (firmware runtime)
    loop {
        // Monitor for security events
        // This would be implemented in a real firmware environment
    }
}

/// SentinelFirmware library implementation
pub mod sentinel_firmware {
    use arch::{self, arch::Architecture, cpu::CpuInfo};
    use boot::secure_boot::SecureBootManager;
    use integrity::firmware::FirmwareIntegrityChecker;
    use vulnerability::{self, ScanResult, VulnerabilityScanner};
    use hardware::{self, lockdown::LockdownConfig, HardwareSecurityController};
    use utils::error::{SentinelError, SentinelResult};

    /// Main SentinelFirmware struct
    pub struct SentinelFirmware {
        /// Secure boot manager
        secure_boot: SecureBootManager,
        /// Firmware integrity checker
        integrity_checker: FirmwareIntegrityChecker,
        /// Vulnerability scanner
        vulnerability_scanner: VulnerabilityScanner,
        /// Hardware security controller
        hardware_controller: HardwareSecurityController,
        /// CPU info
        cpu_info: Option<CpuInfo>,
        /// Is initialized
        initialized: bool,
        /// Is locked down
        locked_down: bool,
    }

    impl SentinelFirmware {
        /// Create a new SentinelFirmware instance
        pub const fn new() -> Self {
            SentinelFirmware {
                secure_boot: SecureBootManager::new(),
                integrity_checker: FirmwareIntegrityChecker::new(),
                vulnerability_scanner: VulnerabilityScanner::new(),
                hardware_controller: HardwareSecurityController::new(),
                cpu_info: None,
                initialized: false,
                locked_down: false,
            }
        }

        /// Initialize SentinelFirmware
        pub fn init(&mut self) -> SentinelResult<()> {
            // Initialize architecture
            arch::init()?;

            // Initialize vulnerability scanner database
            self.vulnerability_scanner.init();

            // Get CPU info
            #[cfg(target_arch = "x86_64")]
            {
                let cpu_info = arch::cpu::x86_64::get_cpu_info();
                self.cpu_info = Some(cpu_info);
                self.vulnerability_scanner.set_cpu_info(cpu_info);
            }

            // Initialize secure boot
            self.secure_boot.init()?;

            self.initialized = true;

            Ok(())
        }

        /// Check if initialized
        pub fn is_initialized(&self) -> bool {
            self.initialized
        }

        /// Get current architecture
        pub fn current_architecture(&self) -> Architecture {
            arch::arch::current()
        }

        /// Get CPU info
        pub fn cpu_info(&self) -> Option<&CpuInfo> {
            self.cpu_info.as_ref()
        }

        /// Scan for vulnerabilities
        pub fn scan_vulnerabilities(&self) -> SentinelResult<ScanResult> {
            if !self.initialized {
                return Err(SentinelError::InvalidParameter);
            }

            Ok(self.vulnerability_scanner.scan_full())
        }

        /// Apply security lockdown
        pub fn apply_lockdown(&mut self) -> SentinelResult<()> {
            if !self.initialized {
                return Err(SentinelError::InvalidParameter);
            }

            // Create lockdown config
            let config = LockdownConfig {
                level: hardware::lockdown::LockdownLevel::Full,
                lock_level: true,
                restrict_msr: true,
                restrict_io: true,
                disable_debug: true,
                disable_perfmon: true,
                disable_virtualization: true,
            };

            // Apply lockdown
            self.hardware_controller.init(config)?;

            self.locked_down = true;

            Ok(())
        }

        /// Check if locked down
        pub fn is_locked_down(&self) -> bool {
            self.locked_down
        }

        /// Get secure boot manager reference
        pub fn secure_boot(&self) -> &SecureBootManager {
            &self.secure_boot
        }

        /// Get integrity checker reference
        pub fn integrity_checker(&self) -> &FirmwareIntegrityChecker {
            &self.integrity_checker
        }

        /// Get vulnerability scanner reference
        pub fn vulnerability_scanner(&self) -> &VulnerabilityScanner {
            &self.vulnerability_scanner
        }

        /// Get hardware controller reference
        pub fn hardware_controller(&self) -> &HardwareSecurityController {
            &self.hardware_controller
        }
    }
}
