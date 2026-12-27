//! Random padding strings, sized like the official implementation.

use rand::Rng;

const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

#[derive(Debug, Clone, Copy)]
pub struct Padding {
    pub min: usize,
    pub max: usize,
}

impl Padding {
    pub fn generate(&self) -> String {
        let mut rng = rand::thread_rng();
        let n = rng.gen_range(self.min..self.max);
        (0..n).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect()
    }
}

pub const AUTH_REQUEST: Padding = Padding { min: 256, max: 2048 };
pub const AUTH_RESPONSE: Padding = Padding { min: 256, max: 2048 };
pub const TCP_REQUEST: Padding = Padding { min: 64, max: 512 };
pub const TCP_RESPONSE: Padding = Padding { min: 128, max: 1024 };
