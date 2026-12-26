pub mod ethtool_ctrl;
pub mod persist;
pub mod sysctl_catalog;

use anyhow::{bail, Result};
use ethtool_ctrl::{apply_ethtool_entry, collect_all_ethtool_items};
use persist::{
    load_baseline, load_persisted, remove_all_persisted_files, save_baseline, save_persisted,
    sync_systemd_unit, write_sysctl_conf, BaselineStore, EthtoolSavedEntry, PersistPaths,
    PersistedStore,
};
use serde::{Deserialize, Serialize};
use sysctl_catalog::{read_sysctl, validate_value, write_sysctl, SYSCTL_CATALOG};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TuningDomain {
    #[default]
    Sysctl,
    Ethtool,
}

impl TuningDomain {
    pub fn toggle(self) -> Self {
        match self {
            TuningDomain::Sysctl => TuningDomain::Ethtool,
            TuningDomain::Ethtool => TuningDomain::Sysctl,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TuningDomain::Sysctl => "Sysctl",
            TuningDomain::Ethtool => "Ethtool",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthtoolGroup {
    Offloads,
    Rings,
    Channels,
    Coalescing,
    Pause,
    LinkWol,
    Eee,
    Fec,
    PrivFlags,
}

impl EthtoolGroup {
    pub fn label(self) -> &'static str {
        match self {
            EthtoolGroup::Offloads => "Offloads & Features",
            EthtoolGroup::Rings => "Ring Buffers",
            EthtoolGroup::Channels => "Channels & Queues",
            EthtoolGroup::Coalescing => "Interrupt Coalescing",
            EthtoolGroup::Pause => "Pause / Flow Control",
            EthtoolGroup::LinkWol => "Link Speed & WoL",
            EthtoolGroup::Eee => "Energy-Efficient (EEE)",
            EthtoolGroup::Fec => "FEC Encoding",
            EthtoolGroup::PrivFlags => "Private Flags",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            EthtoolGroup::Offloads => "Offloads",
            EthtoolGroup::Rings => "Rings",
            EthtoolGroup::Channels => "Channels",
            EthtoolGroup::Coalescing => "Coalescing",
            EthtoolGroup::Pause => "Pause",
            EthtoolGroup::LinkWol => "LinkWol",
            EthtoolGroup::Eee => "Eee",
            EthtoolGroup::Fec => "Fec",
            EthtoolGroup::PrivFlags => "PrivFlags",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueKind {
    Bool01,
    OnOff,
    Uint {
        min: u64,
        max: Option<u64>,
        unit: &'static str,
    },
    UintPair,
    UintTriple,
    Enum(Vec<String>),
    Text,
}

impl ValueKind {
    pub fn format_spec(&self) -> String {
        match self {
            ValueKind::Bool01 => "0 | 1".to_string(),
            ValueKind::OnOff => "on | off".to_string(),
            ValueKind::Uint { min, max: Some(mx), unit } => {
                if unit.is_empty() {
                    format!("int {min}..={mx}")
                } else {
                    format!("int {min}..={mx} {unit}")
                }
            }
            ValueKind::Uint { min, max: None, unit } => {
                if unit.is_empty() {
                    format!("int >= {min}")
                } else {
                    format!("int >= {min} {unit}")
                }
            }
            ValueKind::UintPair => "2 ints: 'low high'".to_string(),
            ValueKind::UintTriple => "3 ints: 'min default max'".to_string(),
            ValueKind::Enum(choices) => choices.join(" | "),
            ValueKind::Text => "text".to_string(),
        }
    }

    pub fn next_toggle_value(&self, current: &str) -> Option<String> {
        match self {
            ValueKind::Bool01 => {
                if current.trim() == "1" {
                    Some("0".to_string())
                } else {
                    Some("1".to_string())
                }
            }
            ValueKind::OnOff => {
                if current.trim().eq_ignore_ascii_case("on") {
                    Some("off".to_string())
                } else {
                    Some("on".to_string())
                }
            }
            ValueKind::Enum(choices) if !choices.is_empty() => {
                let idx = choices
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(current.trim()))
                    .map(|i| (i + 1) % choices.len())
                    .unwrap_or(0);
                Some(choices[idx].clone())
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EthtoolParamMeta {
    pub group: String,
    pub param: String,
    pub set_flag: String,
}

#[derive(Debug, Clone)]
pub struct TuningItem {
    pub id: String,
    pub domain: TuningDomain,
    pub group: String,
    pub name: String,
    pub interface: Option<String>,
    pub current: String,
    pub original: String,
    pub kind: ValueKind,
    pub read_only: bool,
    pub available: bool,
    pub modified: bool,
    pub persisted: bool,
    pub description: String,
    pub hint: String,
    pub warning: Option<String>,
    pub ethtool_meta: Option<EthtoolParamMeta>,
}

pub struct TuningManager {
    pub paths: PersistPaths,
    pub baseline: BaselineStore,
    pub persisted: PersistedStore,
}

impl TuningManager {
    pub fn system_default() -> Self {
        let paths = PersistPaths::system_default();
        let baseline = load_baseline(&paths);
        let persisted = load_persisted(&paths);
        Self {
            paths,
            baseline,
            persisted,
        }
    }

    pub fn with_paths(paths: PersistPaths) -> Self {
        let baseline = load_baseline(&paths);
        let persisted = load_persisted(&paths);
        Self {
            paths,
            baseline,
            persisted,
        }
    }

    pub fn reload_stores(&mut self) {
        self.baseline = load_baseline(&self.paths);
        self.persisted = load_persisted(&self.paths);
    }

    pub fn load_sysctl_items(&self) -> Vec<TuningItem> {
        let mut items = Vec::with_capacity(SYSCTL_CATALOG.len());
        for def in SYSCTL_CATALOG {
            let (current, available) = match read_sysctl(def.key) {
                Ok(v) => (v, true),
                Err(_) => ("N/A".to_string(), false),
            };
            let original = self
                .baseline
                .sysctl
                .get(def.key)
                .cloned()
                .unwrap_or_else(|| current.clone());
            let persisted = self.persisted.sysctl.contains_key(def.key);
            let modified = available && (current != original || persisted);

            items.push(TuningItem {
                id: def.key.to_string(),
                domain: TuningDomain::Sysctl,
                group: def.group.to_string(),
                name: def.key.to_string(),
                interface: None,
                current,
                original,
                kind: def.kind_spec.to_value_kind(),
                read_only: !available,
                available,
                modified,
                persisted,
                description: def.description.to_string(),
                hint: def.hint.to_string(),
                warning: def.warning.map(str::to_string),
                ethtool_meta: None,
            });
        }
        items
    }

    pub fn load_ethtool_items(&self, iface: &str) -> (Vec<TuningItem>, Option<String>) {
        let (mut items, note) = collect_all_ethtool_items(iface);
        for item in &mut items {
            if let Some(base) = self
                .baseline
                .ethtool
                .get(iface)
                .and_then(|m| m.get(&item.id))
            {
                item.original = base.value.clone();
            }
            let persisted = self
                .persisted
                .ethtool
                .get(iface)
                .is_some_and(|m| m.contains_key(&item.id));
            item.persisted = persisted;
            item.modified = item.current != item.original || persisted;
        }
        (items, note)
    }

    pub fn apply_item(&mut self, item: &TuningItem, new_value: &str) -> Result<String> {
        if item.read_only || !item.available {
            bail!("{} is read-only or unavailable on this system", item.name);
        }
        let validated = validate_value(&item.kind, new_value)?;

        match item.domain {
            TuningDomain::Sysctl => {
                // Capture original baseline before first modification.
                if self.baseline.record_sysctl_if_absent(&item.id, &item.current) {
                    save_baseline(&self.paths, &self.baseline)?;
                }
                write_sysctl(&item.id, &validated)?;
                Ok(format!("Applied {} = {}", item.name, validated))
            }
            TuningDomain::Ethtool => {
                let iface = item
                    .interface
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing interface name for ethtool item"))?;
                let meta = item
                    .ethtool_meta
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing ethtool metadata"))?;
                let base_entry = EthtoolSavedEntry {
                    group: meta.group.clone(),
                    param: meta.param.clone(),
                    value: item.current.clone(),
                    set_flag: meta.set_flag.clone(),
                };
                if self
                    .baseline
                    .record_ethtool_if_absent(iface, &item.id, base_entry)
                {
                    save_baseline(&self.paths, &self.baseline)?;
                }
                let apply_entry = EthtoolSavedEntry {
                    group: meta.group.clone(),
                    param: meta.param.clone(),
                    value: validated.clone(),
                    set_flag: meta.set_flag.clone(),
                };
                apply_ethtool_entry(iface, &apply_entry)?;
                Ok(format!(
                    "Applied {} ({}) = {}",
                    item.name, iface, validated
                ))
            }
        }
    }

    pub fn revert_item(&mut self, item: &TuningItem) -> Result<String> {
        match item.domain {
            TuningDomain::Sysctl => {
                let target = self
                    .baseline
                    .sysctl
                    .get(&item.id)
                    .cloned()
                    .unwrap_or_else(|| item.original.clone());
                if item.available && target != "N/A" {
                    write_sysctl(&item.id, &target)?;
                }
                self.persisted.sysctl.remove(&item.id);
                self.baseline.sysctl.remove(&item.id);
                save_persisted(&self.paths, &self.persisted)?;
                write_sysctl_conf(&self.paths, &self.persisted)?;
                save_baseline(&self.paths, &self.baseline)?;
                Ok(format!("Reverted {} to {} (and removed persistence)", item.name, target))
            }
            TuningDomain::Ethtool => {
                let iface = item
                    .interface
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("missing interface name"))?;
                let entry_opt = self
                    .baseline
                    .ethtool
                    .get(iface)
                    .and_then(|m| m.get(&item.id))
                    .cloned();
                let target_val = if let Some(entry) = entry_opt {
                    apply_ethtool_entry(iface, &entry)?;
                    entry.value
                } else if let Some(meta) = &item.ethtool_meta {
                    let entry = EthtoolSavedEntry {
                        group: meta.group.clone(),
                        param: meta.param.clone(),
                        value: item.original.clone(),
                        set_flag: meta.set_flag.clone(),
                    };
                    apply_ethtool_entry(iface, &entry)?;
                    entry.value
                } else {
                    item.original.clone()
                };

                if let Some(m) = self.persisted.ethtool.get_mut(iface) {
                    m.remove(&item.id);
                    if m.is_empty() {
                        self.persisted.ethtool.remove(iface);
                    }
                }
                if let Some(m) = self.baseline.ethtool.get_mut(iface) {
                    m.remove(&item.id);
                    if m.is_empty() {
                        self.baseline.ethtool.remove(iface);
                    }
                }
                save_persisted(&self.paths, &self.persisted)?;
                sync_systemd_unit(&self.paths, &self.persisted)?;
                save_baseline(&self.paths, &self.baseline)?;
                Ok(format!(
                    "Reverted {} ({}) to {} (and removed persistence)",
                    item.name, iface, target_val
                ))
            }
        }
    }

    pub fn persist_current_overrides(
        &mut self,
        sysctl_items: &[TuningItem],
        ethtool_items: &[TuningItem],
    ) -> Result<String> {
        let mut count = 0usize;

        for item in sysctl_items {
            if !item.available {
                continue;
            }
            if item.current != item.original {
                self.baseline.record_sysctl_if_absent(&item.id, &item.original);
                self.persisted
                    .sysctl
                    .insert(item.id.clone(), item.current.clone());
                count += 1;
            } else if self.persisted.sysctl.contains_key(&item.id) {
                self.persisted.sysctl.insert(item.id.clone(), item.current.clone());
            }
        }

        for item in ethtool_items {
            let (Some(iface), Some(meta)) = (&item.interface, &item.ethtool_meta) else {
                continue;
            };
            if item.current != item.original {
                self.baseline.record_ethtool_if_absent(
                    iface,
                    &item.id,
                    EthtoolSavedEntry {
                        group: meta.group.clone(),
                        param: meta.param.clone(),
                        value: item.original.clone(),
                        set_flag: meta.set_flag.clone(),
                    },
                );
                self.persisted
                    .ethtool
                    .entry(iface.clone())
                    .or_default()
                    .insert(
                        item.id.clone(),
                        EthtoolSavedEntry {
                            group: meta.group.clone(),
                            param: meta.param.clone(),
                            value: item.current.clone(),
                            set_flag: meta.set_flag.clone(),
                        },
                    );
                count += 1;
            }
        }

        save_baseline(&self.paths, &self.baseline)?;
        save_persisted(&self.paths, &self.persisted)?;
        write_sysctl_conf(&self.paths, &self.persisted)?;
        sync_systemd_unit(&self.paths, &self.persisted)?;

        if self.persisted.is_empty() {
            Ok("No modified overrides to persist (persisted configs cleared).".to_string())
        } else {
            Ok(format!(
                "Persisted {} total override(s) ({} new/updated) to 99-bettermon.conf & systemd.",
                self.persisted.total_count(),
                count
            ))
        }
    }

    pub fn revert_all_to_defaults(&mut self) -> Result<String> {
        let mut restored = 0usize;
        let mut errors = Vec::new();

        for (key, orig) in &self.baseline.sysctl {
            match write_sysctl(key, orig) {
                Ok(()) => restored += 1,
                Err(e) => errors.push(format!("{key}: {e}")),
            }
        }

        for (iface, entries) in &self.baseline.ethtool {
            for entry in entries.values() {
                match apply_ethtool_entry(iface, entry) {
                    Ok(()) => restored += 1,
                    Err(e) => errors.push(format!("{iface}/{}: {e}", entry.param)),
                }
            }
        }

        remove_all_persisted_files(&self.paths)?;
        self.persisted = PersistedStore::default();
        self.baseline = BaselineStore::default();
        save_baseline(&self.paths, &self.baseline)?;

        if errors.is_empty() {
            Ok(format!(
                "Reverted {restored} setting(s) to original defaults and removed all persisted configs."
            ))
        } else {
            Ok(format!(
                "Reverted {restored} setting(s); cleared persisted configs; {} error(s): {}",
                errors.len(),
                errors.into_iter().take(2).collect::<Vec<_>>().join("; ")
            ))
        }
    }

    pub fn apply_all_persisted(&self) -> Result<Vec<String>> {
        let mut log = Vec::new();
        for (key, val) in &self.persisted.sysctl {
            match write_sysctl(key, val) {
                Ok(()) => log.push(format!("OK sysctl {key} = {val}")),
                Err(e) => log.push(format!("ERR sysctl {key} = {val}: {e}")),
            }
        }
        for (iface, entries) in &self.persisted.ethtool {
            for entry in entries.values() {
                match apply_ethtool_entry(iface, entry) {
                    Ok(()) => log.push(format!("OK ethtool {iface} {} = {}", entry.param, entry.value)),
                    Err(e) => log.push(format!(
                        "ERR ethtool {iface} {} = {}: {e}",
                        entry.param, entry.value
                    )),
                }
            }
        }
        Ok(log)
    }
}
