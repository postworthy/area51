pub type Code = [u8; 3];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Score {
    pub exact: u8,
    pub misplaced: u8,
}
