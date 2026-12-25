//! Transactional Round hook variable staging (`SessionState` writes apply only after validation).
use crate::admission::variables::validate_change;
use crate::{Error, State, VariablesChange};
use microcrab_auditor::VariableView;
use microcrab_protocol::VariableRole;
use serde_json::Value;

/// Holds staged custom variable mutations for the current Round (`before-round` and `after-round`)
/// over a preview `State`. Nothing mutates live `SessionState` until `into_changes()` commits
/// atomically after hook validation and `Moment::RoundCompleted`.
pub(crate) struct StagedRoundVars {
    live: State,
    shadow: State,
    changes: Vec<VariablesChange>,
}

impl StagedRoundVars {
    pub(crate) fn new(live: &State) -> Self {
        let shadow = live.preview().for_agent();
        Self {
            live: live.clone(),
            shadow,
            changes: Vec::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub(crate) fn take_changes(&mut self) -> Vec<VariablesChange> {
        std::mem::take(&mut self.changes)
    }

    #[cfg(test)]
    pub(crate) fn into_changes(self) -> Vec<VariablesChange> {
        self.changes
    }

    pub(crate) fn get(&self, name: &str) -> Result<Option<Value>, Error> {
        self.ensure_live_open()?;
        if crate::state::wasm::SessionBinding::from_state(self.live.clone())
            .is_reserved_or_reference(name)
        {
            return crate::state::wasm::SessionBinding::from_state(self.live.clone()).get(name);
        }
        Ok(self.shadow.extract(name))
    }

    pub(crate) fn has(&self, name: &str) -> Result<bool, Error> {
        Ok(self.get(name)?.is_some())
    }

    pub(crate) fn get_all(&self) -> Result<Value, Error> {
        self.ensure_live_open()?;
        let mut combined = self.shadow.view_all()?;
        let live_all =
            crate::state::wasm::SessionBinding::from_state(self.live.clone()).get_all()?;
        if let (Value::Object(dst), Value::Object(src)) = (&mut combined, live_all) {
            let live_binding = crate::state::wasm::SessionBinding::from_state(self.live.clone());
            for (k, v) in src {
                if live_binding.is_reserved_or_reference(&k) {
                    dst.insert(k, v);
                }
            }
        }
        Ok(combined)
    }

    pub(crate) fn metadata(&self) -> Result<Value, Error> {
        self.ensure_live_open()?;
        self.shadow.variable_metadata()
    }

    pub(crate) fn stage_change(&mut self, change: VariablesChange) -> Result<(), Error> {
        self.ensure_live_open()?;
        validate_change(&change)?;
        self.live.reject_reference_keys(&change)?;
        self.shadow
            .apply_change_batch(vec![change.clone()], VariableRole::Agent)?;
        self.changes.push(change);
        Ok(())
    }

    fn ensure_live_open(&self) -> Result<(), Error> {
        if !self.live.is_attached() {
            return Ok(());
        }
        // Prove the owning Session is still open by checking reserved access via SessionBinding.
        crate::state::wasm::SessionBinding::from_state(self.live.clone())
            .metadata()
            .map(|_| ())
    }
}

/// Read-only `VariableView` projecting live built-ins/references plus uncommitted staged Round Vars
/// for `Auditor` `RequestPrepared` and `RoundCompleted`.
pub(crate) struct StagedVariableView<'a> {
    live: &'a State,
    staged: Option<&'a std::sync::Arc<std::sync::Mutex<StagedRoundVars>>>,
}

impl<'a> StagedVariableView<'a> {
    pub(crate) fn new(
        live: &'a State,
        staged: Option<&'a std::sync::Arc<std::sync::Mutex<StagedRoundVars>>>,
    ) -> Self {
        Self { live, staged }
    }
}

impl VariableView for StagedVariableView<'_> {
    fn get(&self, name: &str) -> Option<Value> {
        let Some(staged) = self.staged else {
            return VariableView::get(self.live, name);
        };
        let guard = staged.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            drop(guard);
            return VariableView::get(self.live, name);
        }
        guard.get(name).ok().flatten()
    }

    fn get_all(&self, name: &str) -> Option<Value> {
        let Some(staged) = self.staged else {
            return VariableView::get_all(self.live, name);
        };
        let guard = staged.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            drop(guard);
            return VariableView::get_all(self.live, name);
        }
        guard.get_all().ok()?.get(name).cloned()
    }
}
