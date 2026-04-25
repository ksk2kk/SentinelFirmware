//! Trusted Boot Chain implementation for SentinelFirmware
//!
//! This crate implements a secure boot chain that verifies each component
//! before execution, similar to UEFI Secure Boot but with enhanced security.

#![no_std]

use utils::crypto::{self, Hash};
use utils::error::{SentinelError, SentinelResult};
use utils::memory as utils_memory;

/// Boot stage identifier
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootStage {
    /// ROM/BIOS initialization
    RomInit,
    /// Boot ROM (first stage)
    BootRom,
    /// SPL (Secondary Program Loader)
    Spl,
    /// U-Boot/UEFI
    Bootloader,
    /// Kernel
    Kernel,
    /// Initramfs
    Initramfs,
    /// Userspace
    Userspace,
}

/// Boot component information
#[derive(Debug, Clone, Copy)]
pub struct BootComponent {
    /// Stage identifier
    pub stage: BootStage,
    /// Component name
    pub name: &'static str,
    /// Component version
    pub version: u32,
    /// Expected hash
    pub expected_hash: Option<Hash>,
    /// Actual measured hash
    pub measured_hash: Option<Hash>,
    /// Verification status
    pub verified: bool,
}

/// Boot measurement (for PCR-like functionality)
#[derive(Debug, Clone, Copy)]
pub struct BootMeasurement {
    /// Stage when measurement was taken
    pub stage: BootStage,
    /// Measured data hash
    pub hash: Hash,
    /// Measurement timestamp
    pub timestamp: u64,
    /// Measurement index (like PCR index)
    pub index: u8,
}

/// Boot chain module
pub mod chain {
    use super::*;

    /// Boot chain state
    pub struct BootChain {
        /// Current boot stage
        current_stage: BootStage,
        /// Boot components
        components: [Option<BootComponent>; 8],
        /// Measurements taken
        measurements: [Option<BootMeasurement>; 16],
        /// Chain verification status
        chain_verified: bool,
    }

    impl BootChain {
        /// Create a new boot chain
        pub const fn new() -> Self {
            BootChain {
                current_stage: BootStage::RomInit,
                components: [None, None, None, None, None, None, None, None],
                measurements: [None, None, None, None, None, None, None, None,
                             None, None, None, None, None, None, None, None],
                chain_verified: false,
            }
        }

        /// Advance to next boot stage
        pub fn advance_stage(&mut self) -> BootStage {
            self.current_stage = match self.current_stage {
                BootStage::RomInit => BootStage::BootRom,
                BootStage::BootRom => BootStage::Spl,
                BootStage::Spl => BootStage::Bootloader,
                BootStage::Bootloader => BootStage::Kernel,
                BootStage::Kernel => BootStage::Initramfs,
                BootStage::Initramfs => BootStage::Userspace,
                BootStage::Userspace => BootStage::Userspace, // Stay at userspace
            };
            self.current_stage
        }

        /// Get current boot stage
        pub fn current_stage(&self) -> BootStage {
            self.current_stage
        }

        /// Register a boot component
        pub fn register_component(
            &mut self,
            stage: BootStage,
            name: &'static str,
            version: u32,
            expected_hash: Option<Hash>,
        ) -> &mut BootComponent {
            let index = stage as usize;
            self.components[index] = Some(BootComponent {
                stage,
                name,
                version,
                expected_hash,
                measured_hash: None,
                verified: false,
            });
            self.components[index].as_mut().unwrap()
        }

        /// Verify all components in the chain
        pub fn verify_chain(&mut self) -> SentinelResult<()> {
            for component_opt in &self.components {
                if let Some(component) = component_opt {
                    if component.expected_hash.is_some() && component.measured_hash.is_some() {
                        let expected = component.expected_hash.as_ref().unwrap();
                        let measured = component.measured_hash.as_ref().unwrap();

                        if !utils_memory::constant_time_eq(expected.as_bytes(), measured.as_bytes()) {
                            return Err(SentinelError::BootChainVerificationFailed);
                        }
                    }
                }
            }
            self.chain_verified = true;
            Ok(())
        }

        /// Check if chain is verified
        pub fn is_verified(&self) -> bool {
            self.chain_verified
        }

        /// Add a measurement
        pub fn add_measurement(
            &mut self,
            stage: BootStage,
            hash: Hash,
            index: u8,
        ) -> SentinelResult<()> {
            if index as usize >= self.measurements.len() {
                return Err(SentinelError::InvalidParameter);
            }

            self.measurements[index as usize] = Some(BootMeasurement {
                stage,
                hash,
                timestamp: utils::time::now(),
                index,
            });

            Ok(())
        }

        /// Extend a measurement (like TPM PCR extend)
        pub fn extend_measurement(
            &mut self,
            index: u8,
            data: &[u8],
        ) -> SentinelResult<Hash> {
            if index as usize >= self.measurements.len() {
                return Err(SentinelError::InvalidParameter);
            }

            let new_hash = crypto::sha256::hash(data);

            // If existing measurement exists, combine them
            if let Some(existing) = &self.measurements[index as usize] {
                let combined = crypto::sha256::hash_chunks(&[
                    existing.hash.as_bytes(),
                    new_hash.as_bytes(),
                ]);
                self.measurements[index as usize] = Some(BootMeasurement {
                    stage: self.current_stage,
                    hash: combined,
                    timestamp: utils::time::now(),
                    index,
                });
                Ok(combined)
            } else {
                self.measurements[index as usize] = Some(BootMeasurement {
                    stage: self.current_stage,
                    hash: new_hash,
                    timestamp: utils::time::now(),
                    index,
                });
                Ok(new_hash)
            }
        }

        /// Get measurement at index
        pub fn get_measurement(&self, index: u8) -> Option<&BootMeasurement> {
            self.measurements.get(index as usize)?.as_ref()
        }
    }
}

/// Measurement module (PCR-like functionality)
pub mod measurement {
    use super::*;

    /// Measurement Register (like TPM PCR)
    pub struct MeasurementRegister {
        /// Register index
        index: u8,
        /// Current value
        value: Hash,
        /// Is locked (cannot be modified)
        locked: bool,
    }

    impl MeasurementRegister {
        /// Create a new measurement register
        pub const fn new(index: u8) -> Self {
            MeasurementRegister {
                index,
                value: Hash::Sha256([0u8; 32]),
                locked: false,
            }
        }

        /// Extend the register (PCR-like operation)
        pub fn extend(&mut self, data: &[u8]) -> SentinelResult<()> {
            if self.locked {
                return Err(SentinelError::HardwareAccessDenied);
            }

            // Hash the new data
            let data_hash = crypto::sha256::hash(data);

            // Combine with current value: SHA256(current || new)
            let combined = crypto::sha256::hash_chunks(&[
                self.value.as_bytes(),
                data_hash.as_bytes(),
            ]);

            self.value = combined;
            Ok(())
        }

        /// Get current value
        pub fn get(&self) -> &Hash {
            &self.value
        }

        /// Lock the register (cannot be modified until reset)
        pub fn lock(&mut self) {
            self.locked = true;
        }

        /// Check if locked
        pub fn is_locked(&self) -> bool {
            self.locked
        }

        /// Reset to initial state (only if not locked)
        pub fn reset(&mut self) -> SentinelResult<()> {
            if self.locked {
                return Err(SentinelError::HardwareAccessDenied);
            }
            self.value = Hash::Sha256([0u8; 32]);
            Ok(())
        }
    }

    /// Measurement Bank (collection of PCR-like registers)
    pub struct MeasurementBank {
        /// Registers
        registers: [MeasurementRegister; 24],
    }

    impl MeasurementBank {
        /// Create a new measurement bank
        pub const fn new() -> Self {
            // Initialize all 24 registers
            const REG: MeasurementRegister = MeasurementRegister::new(0);
            let mut registers = [REG; 24];
            
            // Set correct indices
            let mut i = 0;
            while i < 24 {
                registers[i] = MeasurementRegister::new(i as u8);
                i += 1;
            }
            
            MeasurementBank { registers }
        }

        /// Get a register by index
        pub fn get_register(&self, index: u8) -> Option<&MeasurementRegister> {
            self.registers.get(index as usize)
        }

        /// Get a mutable register by index
        pub fn get_register_mut(&mut self, index: u8) -> Option<&mut MeasurementRegister> {
            self.registers.get_mut(index as usize)
        }

        /// Extend a register
        pub fn extend(&mut self, index: u8, data: &[u8]) -> SentinelResult<()> {
            if let Some(reg) = self.get_register_mut(index) {
                reg.extend(data)
            } else {
                Err(SentinelError::InvalidParameter)
            }
        }

        /// Lock sensitive registers (PCR 0-7 typically)
        pub fn lock_sensitive_registers(&mut self) {
            for i in 0..8 {
                if let Some(reg) = self.get_register_mut(i) {
                    reg.lock();
                }
            }
        }
    }
}

/// Boot policy module
pub mod policy {
    use super::*;

    /// Secure boot policy
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SecureBootPolicy {
        /// Disabled - no verification
        Disabled,
        /// Audit mode - verify but don't block
        Audit,
        /// Enabled - block unsigned components
        Enabled,
        /// Strict - block anything not in whitelist
        Strict,
    }

    /// Policy decision
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PolicyDecision {
        /// Allow execution
        Allow,
        /// Deny execution
        Deny,
        /// Audit only (allow but log)
        Audit,
    }

    /// Boot policy engine
    pub struct BootPolicy {
        /// Current policy
        policy: SecureBootPolicy,
        /// Allow list hashes
        allow_list: &'static [Hash],
        /// Deny list hashes
        deny_list: &'static [Hash],
    }

    impl BootPolicy {
        /// Create a new boot policy
        pub const fn new(policy: SecureBootPolicy) -> Self {
            BootPolicy {
                policy,
                allow_list: &[],
                deny_list: &[],
            }
        }

        /// Set policy
        pub fn set_policy(&mut self, policy: SecureBootPolicy) {
            self.policy = policy;
        }

        /// Get current policy
        pub fn get_policy(&self) -> SecureBootPolicy {
            self.policy
        }

        /// Evaluate a component against policy
        pub fn evaluate(&self, component: &BootComponent) -> PolicyDecision {
            match self.policy {
                SecureBootPolicy::Disabled => PolicyDecision::Allow,
                SecureBootPolicy::Audit => {
                    if component.verified {
                        PolicyDecision::Audit
                    } else {
                        PolicyDecision::Audit
                    }
                }
                SecureBootPolicy::Enabled => {
                    if component.verified {
                        PolicyDecision::Allow
                    } else {
                        PolicyDecision::Deny
                    }
                }
                SecureBootPolicy::Strict => {
                    if let Some(hash) = &component.measured_hash {
                        if self.allow_list.contains(hash) {
                            PolicyDecision::Allow
                        } else {
                            PolicyDecision::Deny
                        }
                    } else {
                        PolicyDecision::Deny
                    }
                }
            }
        }

        /// Check if hash is in allow list
        pub fn is_allowed(&self, hash: &Hash) -> bool {
            self.allow_list.contains(hash)
        }

        /// Check if hash is in deny list
        pub fn is_denied(&self, hash: &Hash) -> bool {
            self.deny_list.contains(hash)
        }
    }
}

/// Secure boot implementation
pub mod secure_boot {
    use super::*;
    use chain::BootChain;
    use measurement::MeasurementBank;
    use policy::{BootPolicy, PolicyDecision, SecureBootPolicy};

    /// Secure boot manager
    pub struct SecureBootManager {
        /// Boot chain
        boot_chain: BootChain,
        /// Measurement bank (PCR-like)
        measurements: MeasurementBank,
        /// Policy engine
        policy: BootPolicy,
        /// Is secure boot enabled
        enabled: bool,
    }

    impl SecureBootManager {
        /// Create a new secure boot manager
        pub const fn new() -> Self {
            SecureBootManager {
                boot_chain: BootChain::new(),
                measurements: MeasurementBank::new(),
                policy: BootPolicy::new(SecureBootPolicy::Enabled),
                enabled: true,
            }
        }

        /// Initialize secure boot
        pub fn init(&mut self) -> SentinelResult<()> {
            // Measure ROM code into PCR 0
            self.measurements.extend(0, b"SentinelFirmware ROM")?;

            // Lock PCR 0-7 (sensitive measurements)
            self.measurements.lock_sensitive_registers();

            Ok(())
        }

        /// Verify and advance boot stage
        pub fn verify_and_advance(
            &mut self,
            component_name: &'static str,
            component_data: &[u8],
            expected_hash: Option<Hash>,
        ) -> SentinelResult<()> {
            // Measure the component
            let measured_hash = crypto::sha256::hash(component_data);

            // Extend measurement into PCR
            let pcr_index = self.boot_chain.current_stage() as u8;
            self.measurements.extend(pcr_index, component_data)?;

            // Register the component
            let component = self.boot_chain.register_component(
                self.boot_chain.current_stage(),
                component_name,
                1,
                expected_hash,
            );

            component.measured_hash = Some(measured_hash);

            // Verify if expected hash is provided
            if let Some(expected) = expected_hash {
                if !utils_memory::constant_time_eq(measured_hash.as_bytes(), expected.as_bytes()) {
                    component.verified = false;

                    // Check policy
                    let decision = self.policy.evaluate(component);
                    match decision {
                        PolicyDecision::Deny => {
                            return Err(SentinelError::BootChainVerificationFailed);
                        }
                        PolicyDecision::Audit => {
                            // Log but continue
                            utils::warn!("SECURE_BOOT", "Component failed verification but policy allows (audit mode)");
                        }
                        PolicyDecision::Allow => {
                            // Continue
                        }
                    }
                } else {
                    component.verified = true;
                }
            }

            // Advance to next stage
            self.boot_chain.advance_stage();

            Ok(())
        }

        /// Finalize boot chain verification
        pub fn finalize(&mut self) -> SentinelResult<()> {
            self.boot_chain.verify_chain()?;

            // Lock all remaining measurement registers
            for i in 8..24 {
                if let Some(reg) = self.measurements.get_register_mut(i) {
                    reg.lock();
                }
            }

            Ok(())
        }

        /// Get boot chain reference
        pub fn boot_chain(&self) -> &BootChain {
            &self.boot_chain
        }

        /// Get measurements reference
        pub fn measurements(&self) -> &MeasurementBank {
            &self.measurements
        }

        /// Set secure boot policy
        pub fn set_policy(&mut self, policy: SecureBootPolicy) {
            self.policy.set_policy(policy);
        }

        /// Enable/disable secure boot
        pub fn set_enabled(&mut self, enabled: bool) {
            self.enabled = enabled;
        }

        /// Check if secure boot is enabled
        pub fn is_enabled(&self) -> bool {
            self.enabled
        }

        /// Get attestation report (for remote attestation)
        pub fn get_attestation_report(&self) -> AttestationReport {
            let mut pcr_values = [Hash::Sha256([0u8; 32]); 24];
            
            for i in 0..24 {
                if let Some(reg) = self.measurements.get_register(i as u8) {
                    pcr_values[i] = *reg.get();
                }
            }

            AttestationReport {
                pcr_values,
                nonce: 0,
                timestamp: utils::time::now(),
            }
        }
    }

    /// Attestation report (for remote attestation)
    #[derive(Debug, Clone)]
    pub struct AttestationReport {
        /// PCR values
        pub pcr_values: [Hash; 24],
        /// Nonce for freshness
        pub nonce: u64,
        /// Timestamp
        pub timestamp: u64,
    }
}
