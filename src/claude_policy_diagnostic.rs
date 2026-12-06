//! Fixed, non-authorizing classification of the pinned Claude Code doctor output.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ManagedSettings {
    Inconclusive = 0,
    Loaded = 1,
    NotConfigured = 2,
    FailedOrCached = 3,
    Skipped = 4,
    Pending = 5,
    LoadedWithNewCache = 6,
}

impl ManagedSettings {
    pub fn from_wire(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Inconclusive,
            1 => Self::Loaded,
            2 => Self::NotConfigured,
            3 => Self::FailedOrCached,
            4 => Self::Skipped,
            5 => Self::Pending,
            6 => Self::LoadedWithNewCache,
            _ => return None,
        })
    }

    pub fn claim(self) -> &'static str {
        match self {
            Self::Inconclusive => "the diagnostic did not establish the remote settings outcome",
            Self::Loaded => {
                "Claude Code reported remote settings loaded, but this check did not establish a fresh fetch"
            }
            Self::NotConfigured => "Claude Code reported no server-managed settings configured",
            Self::FailedOrCached => "Claude Code reported a fetch failure or cached policy",
            Self::Skipped => "Claude Code reported that the settings fetch was skipped",
            Self::Pending => "Claude Code reported that the settings fetch was still in progress",
            Self::LoadedWithNewCache => {
                "Claude Code reported remote settings loaded and created a cache absent before this diagnostic"
            }
        }
    }
}

pub fn classify(output: &[u8]) -> ManagedSettings {
    use ManagedSettings::*;
    let Ok(text) = std::str::from_utf8(output) else {
        return Inconclusive;
    };
    let mut rows = text.lines().filter_map(|line| {
        line.trim_start()
            .strip_prefix("Managed settings (remote):")
            .map(str::trim)
    });
    let Some(row) = rows.next() else {
        return Inconclusive;
    };
    if rows.next().is_some() || row.chars().any(char::is_control) {
        return Inconclusive;
    }
    let row = row.to_ascii_lowercase();
    if matches!(row.as_str(), "loaded" | "loaded (fresh fetch)") {
        Loaded
    } else if row == "none configured for this organization" {
        NotConfigured
    } else if row.starts_with("failed")
        || row.starts_with("cached")
        || row.starts_with("loaded (cached")
    {
        FailedOrCached
    } else if row.starts_with("skipped") || row.starts_with("not fetched") {
        Skipped
    } else if row.starts_with("checking") || row.starts_with("fetch in progress") {
        Pending
    } else {
        Inconclusive
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_remote_row_is_authoritative_for_diagnostics() {
        use ManagedSettings::*;
        for (text, expected) in [
            ("Managed settings (remote): loaded\r\n", Loaded),
            (
                "Managed settings (remote): loaded (cached policy)",
                FailedOrCached,
            ),
            (
                "Managed settings (remote): failed: request timed out",
                FailedOrCached,
            ),
            (
                "Managed settings (remote): none configured for this organization",
                NotConfigured,
            ),
            (
                "Managed settings (remote): checking… (fetch in progress)",
                Pending,
            ),
            ("Managed settings (remote): skipped", Skipped),
            ("Organization policy: loaded", Inconclusive),
            (
                "Managed settings (remote): loaded\nManaged settings (remote): failed",
                Inconclusive,
            ),
            (
                "Managed settings (remote): loaded (unrecognized)",
                Inconclusive,
            ),
            ("Managed settings (remote): loaded\x1B[1m", Inconclusive),
        ] {
            assert_eq!(classify(text.as_bytes()), expected, "{text}");
        }
        assert_eq!(ManagedSettings::from_wire(7), None);
    }
}
