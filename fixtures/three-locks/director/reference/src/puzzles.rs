use crate::contract::Code;
pub fn secret_for_seed(seed: u64) -> Code {
    let mut value = (seed.wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407) >> 32) % 1000;
    let mut code = [b'0'; 3];
    for digit in code.iter_mut().rev() {
        *digit += (value % 10) as u8;
        value /= 10;
    }
    code
}
