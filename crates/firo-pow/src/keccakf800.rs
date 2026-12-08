//! 22-round `Keccak-f[800]` permutation used by ProgPoW / FiroPoW (`hash_seed` and `hash_final`).

const ROUND_CONSTANTS: [u32; 22] = [
    0x0000_0001,
    0x0000_8082,
    0x0000_808a,
    0x8000_8000,
    0x0000_808b,
    0x8000_0001,
    0x8000_8081,
    0x0000_8009,
    0x0000_008a,
    0x0000_0088,
    0x8000_8009,
    0x8000_000a,
    0x8000_808b,
    0x0000_008b,
    0x0000_8089,
    0x0000_8003,
    0x0000_8002,
    0x0000_0080,
    0x0000_800a,
    0x8000_000a,
    0x8000_8081,
    0x0000_8080,
];

/// Standard Keccak-f[800] rho rotation offsets (mod 32) indexed by `x + 5 * y`.
const RHO_OFFSETS: [u32; 25] = [
    0, 1, 30, 28, 27, 4, 12, 6, 23, 20, 3, 10, 11, 25, 7, 9, 13, 15, 21, 8, 18, 2, 29, 24, 14,
];

/// Pi lane permutation: destination index `pi(x, y) = y + 5 * ((2x + 3y) % 5)`.
const PI_LANE: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

/// Applies the 22-round `Keccak-f[800]` permutation in-place to a 25-word (`u32`) state.
pub fn keccakf800(state: &mut [u32; 25]) {
    for &rc in &ROUND_CONSTANTS {
        // Theta
        let mut c = [0u32; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u32; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho + Pi
        let mut b = [0u32; 25];
        for i in 0..25 {
            b[PI_LANE[i]] = state[i].rotate_left(RHO_OFFSETS[i]);
        }

        // Chi
        for y in (0..25).step_by(5) {
            for x in 0..5 {
                state[y + x] = b[y + x] ^ ((!b[y + ((x + 1) % 5)]) & b[y + ((x + 2) % 5)]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}
