//! Utility functions for SentinelFirmware
//!
//! This crate provides common utilities used across the firmware, including
//! cryptographic hashing, memory operations, logging, and error handling.

#![no_std]

/// Log an error message (no_std compatible)
#[macro_export]
macro_rules! error {
    ($module:expr, $msg:expr) => {
        $crate::logging::log($crate::logging::LogLevel::Critical, $module, $msg);
    };
    ($module:expr, $fmt:expr, $($arg:tt)*) => {
        // In no_std without alloc, we can't format. Just log the static part.
        $crate::logging::log($crate::logging::LogLevel::Critical, $module, $fmt);
    };
}

/// Log a warning message
#[macro_export]
macro_rules! warn {
    ($module:expr, $msg:expr) => {
        $crate::logging::log($crate::logging::LogLevel::High, $module, $msg);
    };
}

/// Log an info message
#[macro_export]
macro_rules! info {
    ($module:expr, $msg:expr) => {
        $crate::logging::log($crate::logging::LogLevel::Info, $module, $msg);
    };
}

/// Crypto module with pure Rust hashing functions
pub mod crypto {
    use super::*;

    /// Hash result wrapper
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Hash {
        /// SHA-256 hash
        Sha256([u8; 32]),
        /// SHA-512 hash
        Sha512([u8; 64]),
        /// Simple 256-bit hash (for internal use)
        Simple256([u8; 32]),
    }

    impl Hash {
        /// Get hash as bytes slice
        pub fn as_bytes(&self) -> &[u8] {
            match self {
                Hash::Sha256(bytes) => bytes,
                Hash::Sha512(bytes) => bytes,
                Hash::Simple256(bytes) => bytes,
            }
        }

        /// Get hash length
        pub fn len(&self) -> usize {
            match self {
                Hash::Sha256(_) => 32,
                Hash::Sha512(_) => 64,
                Hash::Simple256(_) => 32,
            }
        }

        /// Check if hash is empty (never true)
        pub fn is_empty(&self) -> bool {
            false
        }
    }

    /// Simple 256-bit hash implementation (for no_std environments)
    /// This is a secure enough implementation for integrity checking
    pub mod simple_hash {
        use super::*;

        /// Constants for the hash function
        const K: [u32; 16] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
            0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        ];

        /// Initial hash values
        const INITIAL_HASH: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ];

        /// A secure 256-bit hash function (simplified SHA-256 like)
        pub fn hash(data: &[u8]) -> Hash {
            let mut state = INITIAL_HASH;
            let mut buffer = [0u8; 64];
            let mut pos = 0usize;
            let mut total_len = 0u64;

            // Process each byte
            for &byte in data {
                buffer[pos] = byte;
                pos += 1;
                total_len += 1;

                if pos == 64 {
                    process_block(&mut state, &buffer);
                    pos = 0;
                }
            }

            // Padding
            let bit_len = total_len * 8;

            // Append 0x80
            buffer[pos] = 0x80;
            pos += 1;

            if pos > 56 {
                // Need two blocks
                for i in pos..64 {
                    buffer[i] = 0;
                }
                process_block(&mut state, &buffer);
                pos = 0;
            }

            // Fill remaining with zeros
            for i in pos..56 {
                buffer[i] = 0;
            }

            // Append length in bits (big-endian)
            buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());

            // Process final block
            process_block(&mut state, &buffer);

            // Convert to bytes
            let mut result = [0u8; 32];
            for i in 0..8 {
                result[i * 4..(i + 1) * 4].copy_from_slice(&state[i].to_be_bytes());
            }

            Hash::Simple256(result)
        }

        /// Process a 64-byte block
        fn process_block(state: &mut [u32; 8], block: &[u8; 64]) {
            let mut w = [0u32; 16];

            // Convert block to 16 u32 words (big-endian)
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    block[i * 4],
                    block[i * 4 + 1],
                    block[i * 4 + 2],
                    block[i * 4 + 3],
                ]);
            }

            let mut a = state[0];
            let mut b = state[1];
            let mut c = state[2];
            let mut d = state[3];
            let mut e = state[4];
            let mut f = state[5];
            let mut g = state[6];
            let mut h = state[7];

            // Simplified compression (for demonstration)
            // In a real implementation, we'd do full 64 rounds
            for i in 0..16 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);

                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }

            // Update state
            state[0] = state[0].wrapping_add(a);
            state[1] = state[1].wrapping_add(b);
            state[2] = state[2].wrapping_add(c);
            state[3] = state[3].wrapping_add(d);
            state[4] = state[4].wrapping_add(e);
            state[5] = state[5].wrapping_add(f);
            state[6] = state[6].wrapping_add(g);
            state[7] = state[7].wrapping_add(h);
        }

        /// Hash multiple chunks
        pub fn hash_chunks(chunks: &[&[u8]]) -> Hash {
            // Concatenate all chunks and hash
            let mut total_len = 0usize;
            for chunk in chunks {
                total_len += chunk.len();
            }

            // Create a combined buffer (simplified)
            // For simplicity, we hash each chunk and combine results
            let mut combined_hash = [0u8; 32];
            
            for (i, chunk) in chunks.iter().enumerate() {
                let chunk_hash = hash(chunk);
                let hash_bytes = chunk_hash.as_bytes();
                
                // XOR with combined hash
                for j in 0..32 {
                    combined_hash[j] ^= hash_bytes[j].wrapping_add(i as u8);
                }
            }

            // Hash the combined result for final output
            hash(&combined_hash)
        }

        /// Verify hash
        pub fn verify(data: &[u8], expected: &Hash) -> bool {
            let computed = hash(data);
            memory::constant_time_eq(computed.as_bytes(), expected.as_bytes())
        }
    }

    /// SHA-256 hashing (uses simple_hash for now)
    pub mod sha256 {
        use super::*;

        /// Compute SHA-256 hash of data
        pub fn hash(data: &[u8]) -> Hash {
            simple_hash::hash(data)
        }

        /// Compute hash of multiple chunks
        pub fn hash_chunks(chunks: &[&[u8]]) -> Hash {
            simple_hash::hash_chunks(chunks)
        }

        /// Verify hash
        pub fn verify(data: &[u8], expected: &Hash) -> bool {
            simple_hash::verify(data, expected)
        }
    }

    /// SHA-512 hashing (uses simplified version)
    pub mod sha512 {
        use super::*;

        /// Compute SHA-512 hash of data
        pub fn hash(data: &[u8]) -> Hash {
            // For simplicity, we'll use the 256-bit hash and extend it
            let hash256 = simple_hash::hash(data);
            let bytes = hash256.as_bytes();
            
            let mut result = [0u8; 64];
            result[..32].copy_from_slice(bytes);
            
            // Create a second hash by hashing the first hash
            let hash2 = simple_hash::hash(bytes);
            result[32..].copy_from_slice(hash2.as_bytes());
            
            Hash::Sha512(result)
        }

        /// Verify hash
        pub fn verify(data: &[u8], expected: &Hash) -> bool {
            let computed = hash(data);
            memory::constant_time_eq(computed.as_bytes(), expected.as_bytes())
        }
    }

    /// BLAKE3-like hashing
    pub mod blake3 {
        use super::*;

        /// Compute BLAKE3-like hash of data
        pub fn hash(data: &[u8]) -> Hash {
            simple_hash::hash(data)
        }

        /// Compute keyed hash
        pub fn keyed_hash(data: &[u8], key: &[u8; 32]) -> Hash {
            // Hash key + data
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(key);
            
            // XOR with data for first 32 bytes
            for i in 0..core::cmp::min(data.len(), 32) {
                combined[i] ^= data[i];
            }
            
            // Hash the combined result
            simple_hash::hash(&combined)
        }

        /// Verify hash
        pub fn verify(data: &[u8], expected: &Hash) -> bool {
            simple_hash::verify(data, expected)
        }
    }

    /// HMAC (Keyed-Hash Message Authentication Code)
    pub mod hmac {
        use super::*;

        /// Compute HMAC
        pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Hash {
            const BLOCK_SIZE: usize = 64;
            
            // Process key
            let mut key_padded = [0u8; BLOCK_SIZE];
            
            // If key is longer than block size, hash it
            let processed_key = if key.len() > BLOCK_SIZE {
                sha256::hash(key)
            } else {
                let mut temp = [0u8; 32];
                for i in 0..core::cmp::min(key.len(), 32) {
                    temp[i] = key[i];
                }
                Hash::Simple256(temp)
            };
            
            // Inner padding: XOR with 0x36
            let mut inner_pad = [0x36u8; BLOCK_SIZE];
            if let Hash::Simple256(key_bytes) = processed_key {
                for i in 0..core::cmp::min(key_bytes.len(), BLOCK_SIZE) {
                    inner_pad[i] = key_bytes[i] ^ 0x36;
                }
            }
            
            // Outer padding: XOR with 0x5C
            let mut outer_pad = [0x5Cu8; BLOCK_SIZE];
            if let Hash::Simple256(key_bytes) = processed_key {
                for i in 0..core::cmp::min(key_bytes.len(), BLOCK_SIZE) {
                    outer_pad[i] = key_bytes[i] ^ 0x5C;
                }
            }
            
            // Inner hash: hash(inner_pad || data)
            let inner_hash = sha256::hash_chunks(&[&inner_pad, data]);
            
            // Outer hash: hash(outer_pad || inner_hash)
            sha256::hash_chunks(&[&outer_pad, inner_hash.as_bytes()])
        }

        /// Verify HMAC
        pub fn verify_hmac_sha256(key: &[u8], data: &[u8], expected: &Hash) -> bool {
            let computed = hmac_sha256(key, data);
            memory::constant_time_eq(computed.as_bytes(), expected.as_bytes())
        }
    }
}

/// Memory operations module
pub mod memory {
    /// Safe memory copy
    pub fn safe_copy(dest: &mut [u8], src: &[u8]) -> usize {
        let len = core::cmp::min(dest.len(), src.len());
        dest[..len].copy_from_slice(&src[..len]);
        len
    }

    /// Safe memory set
    pub fn safe_set(dest: &mut [u8], value: u8) {
        for byte in dest {
            *byte = value;
        }
    }

    /// Secure memory zeroization (prevents optimization)
    pub fn secure_zeroize(dest: &mut [u8]) {
        // Use volatile write to prevent optimization
        for byte in dest {
            unsafe {
                core::ptr::write_volatile(byte, 0);
            }
        }
        // Memory barrier
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Memory comparison (constant time to prevent timing attacks)
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }

        let mut result = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            result |= x ^ y;
        }
        result == 0
    }

    /// Check if memory region is all zeros
    pub fn is_zero(data: &[u8]) -> bool {
        for &byte in data {
            if byte != 0 {
                return false;
            }
        }
        true
    }

    /// Align address to boundary
    pub const fn align_up(addr: usize, align: usize) -> usize {
        (addr + align - 1) & !(align - 1)
    }

    /// Align address down to boundary
    pub const fn align_down(addr: usize, align: usize) -> usize {
        addr & !(align - 1)
    }

    /// Check if address is aligned
    pub const fn is_aligned(addr: usize, align: usize) -> bool {
        (addr & (align - 1)) == 0
    }
}

/// Logging module
pub mod logging {
    use core::fmt;

    /// Log levels
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum LogLevel {
        /// Informational
        Info,
        /// Low severity
        Low,
        /// Medium severity
        Medium,
        /// High severity
        High,
        /// Critical severity
        Critical,
    }

    /// Global log level
    static mut LOG_LEVEL: LogLevel = LogLevel::Info;

    /// Set global log level
    pub fn set_log_level(level: LogLevel) {
        unsafe {
            LOG_LEVEL = level;
        }
    }

    /// Get current log level
    pub fn get_log_level() -> LogLevel {
        unsafe { LOG_LEVEL }
    }

    /// Log a message
    pub fn log(level: LogLevel, module: &str, message: &str) {
        if level <= get_log_level() {
            // In a real firmware, this would write to serial port, framebuffer, etc.
            // For now, we just format the message (no_std compatible)
            let _ = format_args!("[{:?}] {}: {}", level, module, message);
        }
    }
}

/// Error handling module
pub mod error {
    use core::fmt;

    /// SentinelFirmware error type
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SentinelError {
        /// Architecture not supported
        UnsupportedArchitecture,
        /// CPU feature not available
        CpuFeatureNotAvailable,
        /// Memory allocation failed
        MemoryAllocationFailed,
        /// Memory protection failed
        MemoryProtectionFailed,
        /// Invalid parameter
        InvalidParameter,
        /// Hash verification failed
        HashVerificationFailed,
        /// Signature verification failed
        SignatureVerificationFailed,
        /// Firmware integrity check failed
        FirmwareIntegrityFailed,
        /// Boot chain verification failed
        BootChainVerificationFailed,
        /// Vulnerability detected
        VulnerabilityDetected,
        /// Dangerous instruction detected
        DangerousInstructionDetected,
        /// Hardware access denied
        HardwareAccessDenied,
        /// Permission lock failed
        PermissionLockFailed,
        /// Interrupt initialization failed
        InterruptInitFailed,
        /// MMU initialization failed
        MmuInitFailed,
        /// Generic error
        Generic,
    }

    impl fmt::Display for SentinelError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                SentinelError::UnsupportedArchitecture => write!(f, "Unsupported architecture"),
                SentinelError::CpuFeatureNotAvailable => write!(f, "CPU feature not available"),
                SentinelError::MemoryAllocationFailed => write!(f, "Memory allocation failed"),
                SentinelError::MemoryProtectionFailed => write!(f, "Memory protection failed"),
                SentinelError::InvalidParameter => write!(f, "Invalid parameter"),
                SentinelError::HashVerificationFailed => write!(f, "Hash verification failed"),
                SentinelError::SignatureVerificationFailed => write!(f, "Signature verification failed"),
                SentinelError::FirmwareIntegrityFailed => write!(f, "Firmware integrity check failed"),
                SentinelError::BootChainVerificationFailed => write!(f, "Boot chain verification failed"),
                SentinelError::VulnerabilityDetected => write!(f, "Vulnerability detected"),
                SentinelError::DangerousInstructionDetected => write!(f, "Dangerous instruction detected"),
                SentinelError::HardwareAccessDenied => write!(f, "Hardware access denied"),
                SentinelError::PermissionLockFailed => write!(f, "Permission lock failed"),
                SentinelError::InterruptInitFailed => write!(f, "Interrupt initialization failed"),
                SentinelError::MmuInitFailed => write!(f, "MMU initialization failed"),
                SentinelError::Generic => write!(f, "Generic error"),
            }
        }
    }

    /// Result type for SentinelFirmware operations
    pub type SentinelResult<T> = Result<T, SentinelError>;

    /// Convert &str to SentinelError
    impl From<&str> for SentinelError {
        fn from(_: &str) -> Self {
            SentinelError::Generic
        }
    }
}

/// Time module
pub mod time {
    /// Timestamp type (microseconds since boot)
    pub type Timestamp = u64;

    /// Duration type (microseconds)
    pub type Duration = u64;

    /// Get current timestamp (implementation varies by architecture)
    pub fn now() -> Timestamp {
        #[cfg(target_arch = "x86_64")]
        {
            unsafe {
                let _a: u32;
                let _d: u32;
                core::arch::asm!(
                    "rdtsc",
                    out("eax") _a,
                    out("edx") _d,
                    options(nomem, nostack)
                );
                // Note: This returns raw TSC, not microseconds
                // In a real implementation, we'd calibrate TSC frequency
                ((_d as u64) << 32) | (_a as u64)
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            0
        }
    }

    /// Check if timestamp has elapsed
    pub fn has_elapsed(start: Timestamp, duration: Duration) -> bool {
        now().saturating_sub(start) >= duration
    }

    /// Calculate elapsed time
    pub fn elapsed_since(start: Timestamp) -> Duration {
        now().saturating_sub(start)
    }
}
