use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Saved `ethtool` setting metadata so boot-time persistence and full revert
/// can reconstruct exact `ethtool` arguments without re-parsing live state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthtoolSavedEntry {
    pub group: String,
    pub param: String,
    pub value: String,
    #[serde(default)]
    pub set_flag: String,
}

/// Immutable baseline captured before the first modification of each parameter.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BaselineStore {
    #[serde(default)]
    pub sysctl: BTreeMap<String, String>,
    /// Keyed by `iface_name -> param_id -> saved entry`.
    #[serde(default)]
    pub ethtool: BTreeMap<String, BTreeMap<String, EthtoolSavedEntry>>,
}

impl BaselineStore {
    pub fn record_sysctl_if_absent(&mut self, key: &str, value: &str) -> bool {
        if self.sysctl.contains_key(key) {
            return false;
        }
        self.sysctl.insert(key.to_string(), value.to_string());
        true
    }

    pub fn record_ethtool_if_absent(
        &mut self,
        iface: &str,
        id: &str,
        entry: EthtoolSavedEntry,
    ) -> bool {
        let map = self.ethtool.entry(iface.to_string()).or_default();
        if map.contains_key(id) {
            return false;
        }
        map.insert(id.to_string(), entry);
        true
    }

    pub fn is_empty(&self) -> bool {
        self.sysctl.is_empty() && self.ethtool.values().all(|m| m.is_empty())
    }
}

/// Persisted overrides re-applied automatically on boot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedStore {
    #[serde(default)]
    pub sysctl: BTreeMap<String, String>,
    /// Keyed by `iface_name -> param_id -> saved entry`.
    #[serde(default)]
    pub ethtool: BTreeMap<String, BTreeMap<String, EthtoolSavedEntry>>,
}

impl PersistedStore {
    pub fn total_count(&self) -> usize {
        self.sysctl.len() + self.ethtool.values().map(|m| m.len()).sum::<usize>()
    }

    pub fn has_ethtool(&self) -> bool {
        self.ethtool.values().any(|m| !m.is_empty())
    }

    pub fn is_empty(&self) -> bool {
        self.sysctl.is_empty() && !self.has_ethtool()
    }
}

/// Filesystem paths used for baseline tracking, `/etc/sysctl.d`, and systemd boot persistence.
#[derive(Debug, Clone)]
pub struct PersistPaths {
    pub state_dir: PathBuf,
    pub sysctl_conf_path: PathBuf,
    pub systemd_unit_path: PathBuf,
    pub systemd_wants_link: PathBuf,
    pub run_systemctl: bool,
}

impl PersistPaths {
    pub fn system_default() -> Self {
        Self {
            state_dir: PathBuf::from("/var/lib/bettermon"),
            sysctl_conf_path: PathBuf::from("/etc/sysctl.d/99-bettermon.conf"),
            systemd_unit_path: PathBuf::from("/etc/systemd/system/bettermon-tuning.service"),
            systemd_wants_link: PathBuf::from(
                "/etc/systemd/system/multi-user.target.wants/bettermon-tuning.service",
            ),
            run_systemctl: true,
        }
    }

    pub fn in_temp_dir(root: &Path) -> Self {
        Self {
            state_dir: root.join("var/lib/bettermon"),
            sysctl_conf_path: root.join("etc/sysctl.d/99-bettermon.conf"),
            systemd_unit_path: root.join("etc/systemd/system/bettermon-tuning.service"),
            systemd_wants_link: root
                .join("etc/systemd/system/multi-user.target.wants/bettermon-tuning.service"),
            run_systemctl: false,
        }
    }

    pub fn baseline_path(&self) -> PathBuf {
        self.state_dir.join("baseline.json")
    }

    pub fn persisted_path(&self) -> PathBuf {
        self.state_dir.join("persisted.json")
    }
}

pub fn load_baseline(paths: &PersistPaths) -> BaselineStore {
    fs::read_to_string(paths.baseline_path())
        .ok()
        .and_then(|txt| serde_json::from_str(&txt).ok())
        .unwrap_or_default()
}

pub fn save_baseline(paths: &PersistPaths, store: &BaselineStore) -> Result<()> {
    if store.is_empty() {
        let p = paths.baseline_path();
        if p.exists() {
            let _ = fs::remove_file(p);
        }
        return Ok(());
    }
    atomic_write_json(&paths.baseline_path(), store)
}

pub fn load_persisted(paths: &PersistPaths) -> PersistedStore {
    fs::read_to_string(paths.persisted_path())
        .ok()
        .and_then(|txt| serde_json::from_str(&txt).ok())
        .unwrap_or_default()
}

pub fn save_persisted(paths: &PersistPaths, store: &PersistedStore) -> Result<()> {
    if store.is_empty() {
        let p = paths.persisted_path();
        if p.exists() {
            let _ = fs::remove_file(p);
        }
        return Ok(());
    }
    atomic_write_json(&paths.persisted_path(), store)
}

fn atomic_write(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).with_context(|| format!("write temp file {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(value).context("serialize tuning store")?;
    atomic_write(path, &format!("{json}\n"))
}

pub fn write_sysctl_conf(paths: &PersistPaths, store: &PersistedStore) -> Result<()> {
    if store.sysctl.is_empty() {
        if paths.sysctl_conf_path.exists() {
            fs::remove_file(&paths.sysctl_conf_path).with_context(|| {
                format!("remove {}", paths.sysctl_conf_path.display())
            })?;
        }
        return Ok(());
    }

    let mut content = String::from(
        "# Managed by bettermon (Tab 6: Tuning).\n\
         # Revert everything to original defaults with: sudo bettermon --revert-all\n\n",
    );
    for (k, v) in &store.sysctl {
        let normalized = v.split_whitespace().collect::<Vec<_>>().join(" ");
        content.push_str(&format!("{k} = {normalized}\n"));
    }
    atomic_write(&paths.sysctl_conf_path, &content)
}

fn find_bettermon_exec_path() -> String {
    if let Ok(exe) = std::env::current_exe() {
        if exe.exists() {
            return exe.to_string_lossy().into_owned();
        }
    }
    "/usr/bin/bettermon".to_string()
}

pub fn sync_systemd_unit(paths: &PersistPaths, store: &PersistedStore) -> Result<()> {
    if !store.has_ethtool() {
        let removed_link = if paths.systemd_wants_link.symlink_metadata().is_ok() {
            fs::remove_file(&paths.systemd_wants_link).ok();
            true
        } else {
            false
        };
        let removed_unit = if paths.systemd_unit_path.exists() {
            fs::remove_file(&paths.systemd_unit_path).ok();
            true
        } else {
            false
        };
        if paths.run_systemctl && (removed_link || removed_unit) {
            let _ = Command::new("systemctl").arg("daemon-reload").output();
        }
        return Ok(());
    }

    let exec = find_bettermon_exec_path();
    let unit = format!(
        "[Unit]\n\
         Description=Apply persisted bettermon ethtool network tuning\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={exec} --apply-persisted\n\
         RemainAfterExit=yes\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );
    atomic_write(&paths.systemd_unit_path, &unit)?;

    if let Some(wants_dir) = paths.systemd_wants_link.parent() {
        fs::create_dir_all(wants_dir)
            .with_context(|| format!("create {}", wants_dir.display()))?;
    }
    if paths.systemd_wants_link.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&paths.systemd_wants_link);
    }
    symlink(&paths.systemd_unit_path, &paths.systemd_wants_link).with_context(|| {
        format!(
            "create symlink {} -> {}",
            paths.systemd_wants_link.display(),
            paths.systemd_unit_path.display()
        )
    })?;

    if paths.run_systemctl {
        let _ = Command::new("systemctl").arg("daemon-reload").output();
    }
    Ok(())
}

pub fn remove_all_persisted_files(paths: &PersistPaths) -> Result<()> {
    let empty = PersistedStore::default();
    write_sysctl_conf(paths, &empty)?;
    sync_systemd_unit(paths, &empty)?;
    let p = paths.persisted_path();
    if p.exists() {
        fs::remove_file(&p).with_context(|| format!("remove {}", p.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("bettermon-persist-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn baseline_never_overwrites_original_value() {
        let mut b = BaselineStore::default();
        assert!(b.record_sysctl_if_absent("net.core.rmem_max", "212992"));
        assert!(!b.record_sysctl_if_absent("net.core.rmem_max", "16777216"));
        assert_eq!(b.sysctl.get("net.core.rmem_max").map(String::as_str), Some("212992"));

        let e1 = EthtoolSavedEntry {
            group: "Offloads".into(),
            param: "generic-receive-offload".into(),
            value: "on".into(),
            set_flag: "-K".into(),
        };
        let e2 = EthtoolSavedEntry {
            value: "off".into(),
            ..e1.clone()
        };
        assert!(b.record_ethtool_if_absent("eth0", "ethtool:Offloads:generic-receive-offload", e1));
        assert!(!b.record_ethtool_if_absent("eth0", "ethtool:Offloads:generic-receive-offload", e2));
        assert_eq!(
            b.ethtool["eth0"]["ethtool:Offloads:generic-receive-offload"].value,
            "on"
        );
    }

    #[test]
    fn persist_and_revert_all_files_round_trip() {
        let root = temp_root("roundtrip");
        let paths = PersistPaths::in_temp_dir(&root);

        let mut persisted = PersistedStore::default();
        persisted
            .sysctl
            .insert("net.core.rmem_max".into(), "16777216".into());
        persisted
            .ethtool
            .entry("eth0".into())
            .or_default()
            .insert(
                "ethtool:Rings:rx".into(),
                EthtoolSavedEntry {
                    group: "Rings".into(),
                    param: "rx".into(),
                    value: "4096".into(),
                    set_flag: "-G".into(),
                },
            );

        save_persisted(&paths, &persisted).unwrap();
        write_sysctl_conf(&paths, &persisted).unwrap();
        sync_systemd_unit(&paths, &persisted).unwrap();

        assert!(paths.persisted_path().exists());
        let conf = fs::read_to_string(&paths.sysctl_conf_path).unwrap();
        assert!(conf.contains("net.core.rmem_max = 16777216"));
        let unit = fs::read_to_string(&paths.systemd_unit_path).unwrap();
        assert!(unit.contains("--apply-persisted"));
        assert!(paths.systemd_wants_link.symlink_metadata().is_ok());

        remove_all_persisted_files(&paths).unwrap();
        assert!(!paths.persisted_path().exists());
        assert!(!paths.sysctl_conf_path.exists());
        assert!(!paths.systemd_unit_path.exists());
        assert!(paths.systemd_wants_link.symlink_metadata().is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
