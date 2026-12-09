//! Deterministic growth of a numerical budget. Capacity is not a resource grant.
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ElasticBudget {
    active: usize,
    ceiling: usize,
}

impl ElasticBudget {
    pub fn new(active: usize, ceiling: usize, hard: usize) -> io::Result<Self> {
        if active == 0 || active > ceiling || ceiling > hard {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid budget bounds",
            ));
        }
        Ok(Self { active, ceiling })
    }

    pub fn active(self) -> usize {
        self.active
    }

    /// Reserve enough capacity for an exact, already-authorized need. Bounds
    /// are checked before growth. An unsuccessful reservation changes nothing.
    pub fn reserve(&mut self, need: usize) -> io::Result<usize> {
        if need > self.ceiling {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "needs {need}, above the approved ceiling of {}",
                    self.ceiling
                ),
            ));
        }
        if need > self.active {
            self.active = need.saturating_add(need.div_ceil(4)).min(self.ceiling);
        }
        Ok(self.active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_growth_is_bounded_and_overage_does_not_change_the_budget() -> io::Result<()> {
        let mut value = ElasticBudget::new(16, 100, 128)?;
        assert_eq!(value.reserve(1)?, 16);
        assert_eq!(value.reserve(20)?, 25);
        assert_eq!(value.reserve(90)?, 100);
        assert!(value.reserve(101).is_err());
        assert_eq!(value.active(), 100);
        assert!(ElasticBudget::new(16, 129, 128).is_err());
        Ok(())
    }
}
