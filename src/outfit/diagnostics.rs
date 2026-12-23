//! Optional, bounded per-demo diagnostics. Only closed reason counters serialize.
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

struct Previous {
    account: u64,
    class: u16,
    unidentified: u64,
}

#[derive(Default, Serialize)]
pub struct Diagnostics {
    pub spawns: u64,
    pub outcomes: BTreeMap<&'static str, u64>,
    pub differing_identified_classes: BTreeMap<&'static str, u64>,
    pub differing_without_intervening_unidentified_spawn: BTreeMap<&'static str, u64>,
    pub evicted_diagnostic_accounts: u64,
    #[serde(skip)]
    unidentified: u64,
    #[serde(skip)]
    previous: VecDeque<Previous>,
}

impl Diagnostics {
    // Reason strings are code-controlled, never native payload or actor text.
    pub fn record(&mut self, account: Option<u64>, class: u16, reason: &'static str) {
        self.spawns += 1;
        *self.outcomes.entry(reason).or_default() += 1;
        let Some(account) = account else {
            self.unidentified += 1;
            return;
        };
        if let Some(index) = self.previous.iter().position(|p| p.account == account) {
            let previous = self.previous.remove(index).unwrap();
            if (1..=9).contains(&class)
                && (1..=9).contains(&previous.class)
                && class != previous.class
            {
                *self.differing_identified_classes.entry(reason).or_default() += 1;
                if previous.unidentified == self.unidentified {
                    *self
                        .differing_without_intervening_unidentified_spawn
                        .entry(reason)
                        .or_default() += 1;
                }
            }
        } else if self.previous.len() == 256 {
            self.previous.pop_front();
            self.evicted_diagnostic_accounts += 1;
        }
        self.previous.push_back(Previous {
            account,
            class,
            unidentified: self.unidentified,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostics_are_bounded_and_never_serialize_accounts() {
        let mut diagnostics = Diagnostics::default();
        diagnostics.record(Some(76561197960265739), 1, "baseline");
        diagnostics.record(Some(76561197960265739), 8, "changed");
        assert_eq!(
            diagnostics.differing_without_intervening_unidentified_spawn["changed"],
            1
        );
        assert!(
            !serde_json::to_string(&diagnostics)
                .unwrap()
                .contains("76561197960265739")
        );
        for account in 1..=300 {
            diagnostics.record(Some(account), 1, "baseline");
        }
        assert_eq!(diagnostics.previous.len(), 256);
        assert!(diagnostics.evicted_diagnostic_accounts > 0);
    }
}
