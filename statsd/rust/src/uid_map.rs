use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::sync::RwLock;

use crate::proto_wire::{ProtoReader, ProtoWriter};
use crate::simd::{hash_bytes_crc32c, FastMap};
use crate::types::{monotonic_now_ns, ConfigKey};

pub const MAX_PACKAGES: usize = 16_384;
pub const MAX_ISOLATED_UIDS: usize = 4_096;
pub const MAX_CHANGES: usize = 1_024;
pub const MAX_UID_DATA_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CONFIG_TIMESTAMPS: usize = 1_024;

// Android UID range constants (system/core/libcutils/include/private/android_filesystem_config.h)
const AID_APP_START: i32 = 10_000;
const AID_APP_END: i32 = 19_999;
const AID_SDK_SANDBOX_PROCESS_START: i32 = 20_000;
const AID_SDK_SANDBOX_PROCESS_END: i32 = 29_999;
const AID_PCC_COMPONENT_PROCESS_START: i32 = 30_000;
const AID_PCC_COMPONENT_PROCESS_END: i32 = 39_999;
const AID_USER_OFFSET: i32 = 100_000;

mod uid_data_fields {
    pub const APPLICATION_INFO: u32 = 1;
    pub const UID: u32 = 1;
    pub const VERSION: u32 = 2;
    pub const VERSION_STRING: u32 = 3;
    pub const APP: u32 = 4;
    pub const INSTALLER: u32 = 5;
    pub const CERTIFICATE_HASH: u32 = 6;
    pub const INSTALLER_INDEX: u32 = 7;
}

mod uid_mapping_fields {
    pub const SNAPSHOTS: u32 = 1;
    pub const CHANGES: u32 = 2;
    pub const INSTALLER_HASH: u32 = 3;
    pub const INSTALLER_NAME: u32 = 4;

    pub const SNAPSHOT_TIMESTAMP_NS: u32 = 1;
    pub const SNAPSHOT_PACKAGE_INFO: u32 = 2;

    pub const PKG_NAME: u32 = 1;
    pub const PKG_VERSION: u32 = 2;
    pub const PKG_UID: u32 = 3;
    pub const PKG_DELETED: u32 = 4;
    pub const PKG_NAME_HASH: u32 = 5;
    pub const PKG_VERSION_STRING: u32 = 6;
    pub const PKG_VERSION_STRING_HASH: u32 = 7;
    pub const PKG_INSTALLER: u32 = 8;
    pub const PKG_INSTALLER_HASH: u32 = 9;
    pub const PKG_INSTALLER_INDEX: u32 = 10;
    pub const PKG_TRUNCATED_CERT_HASH: u32 = 11;

    pub const CHANGE_DELETION: u32 = 1;
    pub const CHANGE_TIMESTAMP_NS: u32 = 2;
    pub const CHANGE_APP: u32 = 3;
    pub const CHANGE_UID: u32 = 4;
    pub const CHANGE_NEW_VERSION: u32 = 5;
    pub const CHANGE_PREV_VERSION: u32 = 6;
    pub const CHANGE_APP_HASH: u32 = 7;
    pub const CHANGE_NEW_VERSION_STRING: u32 = 8;
    pub const CHANGE_PREV_VERSION_STRING: u32 = 9;
    pub const CHANGE_NEW_VERSION_STRING_HASH: u32 = 10;
    pub const CHANGE_PREV_VERSION_STRING_HASH: u32 = 11;
}

#[derive(Clone, Debug)]
pub struct AppData {
    pub uid: i32,
    pub package_name: String,
    pub version_code: i64,
    pub version_string: String,
    pub installer: String,
    pub cert_hash: Vec<u8>,
    pub deleted: bool,
    pub installer_index: Option<u32>,
}

#[derive(Clone, Debug)]
struct ChangeRecord {
    deletion: bool,
    timestamp_ns: i64,
    app: String,
    uid: i32,
    new_version: i64,
    prev_version: i64,
    prev_version_string: String,
    new_version_string: String,
}

#[derive(Default)]
struct UidMapInner {
    apps: FastMap<(i32, String), AppData>,
    uid_to_apps: FastMap<i32, Vec<String>>,
    pkg_to_uids: FastMap<String, Vec<i32>>,
    isolated_to_host: FastMap<i32, i32>,
    changes: VecDeque<ChangeRecord>,
    last_update_per_config: FastMap<ConfigKey, i64>,
    last_snapshot_timestamp_ns: i64,
    dropped_changes: u64,
}

impl UidMapInner {
    #[inline]
    fn host_uid_or_self(&self, uid: i32) -> i32 {
        if let Some(&host) = self.isolated_to_host.get(&uid) {
            return host;
        }
        if uid <= AID_APP_END {
            return uid;
        }
        let app_id = uid % AID_USER_OFFSET;
        if (AID_SDK_SANDBOX_PROCESS_START..=AID_SDK_SANDBOX_PROCESS_END).contains(&app_id) {
            return uid - (AID_SDK_SANDBOX_PROCESS_START - AID_APP_START);
        }
        if (AID_PCC_COMPONENT_PROCESS_START..=AID_PCC_COMPONENT_PROCESS_END).contains(&app_id) {
            return uid - (AID_PCC_COMPONENT_PROCESS_START - AID_APP_START);
        }
        uid
    }

    fn rebuild_secondary_indexes(&mut self) {
        self.uid_to_apps.clear();
        self.pkg_to_uids.clear();

        for ((uid, pkg), data) in &self.apps {
            if data.deleted {
                continue;
            }
            self.uid_to_apps.entry(*uid).or_default().push(pkg.clone());
            self.pkg_to_uids.entry(pkg.clone()).or_default().push(*uid);
        }
    }

    fn index_insert(&mut self, uid: i32, pkg: &str) {
        let apps = self.uid_to_apps.entry(uid).or_default();
        if !apps.iter().any(|p| p == pkg) {
            apps.push(pkg.to_owned());
        }
        let uids = self.pkg_to_uids.entry(pkg.to_owned()).or_default();
        if !uids.contains(&uid) {
            uids.push(uid);
        }
    }

    fn index_remove(&mut self, uid: i32, pkg: &str) {
        if let Some(apps) = self.uid_to_apps.get_mut(&uid) {
            apps.retain(|p| p != pkg);
            if apps.is_empty() {
                self.uid_to_apps.remove(&uid);
            }
        }
        if let Some(uids) = self.pkg_to_uids.get_mut(pkg) {
            uids.retain(|u| *u != uid);
            if uids.is_empty() {
                self.pkg_to_uids.remove(pkg);
            }
        }
    }

    fn push_change(&mut self, record: ChangeRecord) {
        if self.changes.len() >= MAX_CHANGES {
            self.changes.pop_front();
            self.dropped_changes = self.dropped_changes.saturating_add(1);
        }
        self.changes.push_back(record);
    }

    fn ensure_package_capacity(&mut self) -> bool {
        if self.apps.len() < MAX_PACKAGES {
            return true;
        }
        let stale_key = self
            .apps
            .iter()
            .find(|(_, v)| v.deleted)
            .map(|(k, _)| k.clone());
        if let Some(k) = stale_key {
            self.apps.remove(&k);
            return true;
        }
        false
    }
}

pub struct UidMap {
    inner: RwLock<UidMapInner>,
}

impl Default for UidMap {
    fn default() -> Self {
        Self::new()
    }
}

impl UidMap {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(UidMapInner::default()),
        }
    }

    pub fn update_map(
        &self,
        timestamp_ns: i64,
        uid_data_proto: &[u8],
    ) -> Result<usize, String> {
        let parsed = parse_uid_data_proto(uid_data_proto)?;

        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.last_snapshot_timestamp_ns = timestamp_ns;

        for app in inner.apps.values_mut() {
            app.deleted = true;
        }

        let mut loaded = 0usize;
        for app in parsed {
            let key = (app.uid, app.package_name.clone());
            if inner.apps.contains_key(&key) {
                inner.apps.insert(key, app);
                loaded += 1;
            } else if inner.ensure_package_capacity() {
                inner.apps.insert(key, app);
                loaded += 1;
            } else {
                break;
            }
        }

        if inner.apps.len() >= MAX_PACKAGES {
            inner.apps.retain(|_, v| !v.deleted);
        }

        inner.rebuild_secondary_indexes();
        Ok(loaded)
    }

    pub fn update_map_from_proto(&self, uid_data_proto: &[u8]) -> Result<usize, String> {
        self.update_map(monotonic_now_ns(), uid_data_proto)
    }

    pub fn update_map_from_fd(&self, timestamp_ns: i64, fd: OwnedFd) -> Result<usize, String> {
        let mut file = File::from(fd);
        let mut payload = Vec::with_capacity(64 * 1024);
        let mut chunk = [0u8; 16 * 1024];

        loop {
            match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if payload.len().saturating_add(n) > MAX_UID_DATA_BYTES {
                        return Err(format!(
                            "UidData pipe payload exceeded MAX_UID_DATA_BYTES ({MAX_UID_DATA_BYTES})"
                        ));
                    }
                    payload.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("Failed reading UidData pipe: {e}")),
            }
        }
        drop(file);

        self.update_map(timestamp_ns, &payload)
    }

    pub fn update_app(
        &self,
        uid: i32,
        app: &str,
        version_code: i64,
        version_string: &str,
        installer: &str,
        cert_hash: &[u8],
    ) {
        self.update_app_at(
            monotonic_now_ns(),
            uid,
            app,
            version_code,
            version_string,
            installer,
            cert_hash,
        );
    }

    pub fn update_app_at(
        &self,
        timestamp_ns: i64,
        uid: i32,
        app: &str,
        version_code: i64,
        version_string: &str,
        installer: &str,
        cert_hash: &[u8],
    ) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let key = (uid, app.to_owned());

        let (prev_version, prev_version_string) = match inner.apps.get(&key) {
            Some(existing) => (existing.version_code, existing.version_string.clone()),
            None => {
                if !inner.ensure_package_capacity() {
                    return;
                }
                (0, String::new())
            }
        };

        let new_data = AppData {
            uid,
            package_name: app.to_owned(),
            version_code,
            version_string: version_string.to_owned(),
            installer: installer.to_owned(),
            cert_hash: cert_hash.to_vec(),
            deleted: false,
            installer_index: None,
        };

        inner.apps.insert(key, new_data);
        inner.index_insert(uid, app);
        inner.push_change(ChangeRecord {
            deletion: false,
            timestamp_ns,
            app: app.to_owned(),
            uid,
            new_version: version_code,
            prev_version,
            prev_version_string,
            new_version_string: version_string.to_owned(),
        });
    }

    pub fn remove_app(&self, uid: i32, app: &str) {
        self.remove_app_at(monotonic_now_ns(), uid, app);
    }

    pub fn remove_app_at(&self, timestamp_ns: i64, uid: i32, app: &str) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let key = (uid, app.to_owned());

        let (prev_version, prev_version_string) = match inner.apps.get_mut(&key) {
            Some(existing) if !existing.deleted => {
                existing.deleted = true;
                (existing.version_code, existing.version_string.clone())
            }
            _ => (0, String::new()),
        };

        inner.index_remove(uid, app);
        inner.push_change(ChangeRecord {
            deletion: true,
            timestamp_ns,
            app: app.to_owned(),
            uid,
            new_version: 0,
            prev_version,
            prev_version_string,
            new_version_string: String::new(),
        });
    }

    pub fn assign_isolated_uid(&self, isolated_uid: i32, host_uid: i32) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if !inner.isolated_to_host.contains_key(&isolated_uid)
            && inner.isolated_to_host.len() >= MAX_ISOLATED_UIDS
        {
            if let Some(&evict_key) = inner.isolated_to_host.keys().next() {
                inner.isolated_to_host.remove(&evict_key);
            }
        }
        inner.isolated_to_host.insert(isolated_uid, host_uid);
    }

    pub fn remove_isolated_uid(&self, isolated_uid: i32) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.isolated_to_host.remove(&isolated_uid);
    }

    pub fn get_host_uid_or_self(&self, uid: i32) -> i32 {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.host_uid_or_self(uid)
    }

    pub fn get_app_names_for_uid(&self, uid: i32) -> Vec<String> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let host_uid = inner.host_uid_or_self(uid);
        inner.uid_to_apps.get(&host_uid).cloned().unwrap_or_default()
    }

    pub fn get_matching_uids(&self, package: &str) -> Vec<i32> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.pkg_to_uids.get(package).cloned().unwrap_or_default()
    }

    pub fn get_app_version(&self, uid: i32, package: &str) -> i64 {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let host_uid = inner.host_uid_or_self(uid);
        inner
            .apps
            .get(&(host_uid, package.to_owned()))
            .filter(|a| !a.deleted)
            .map(|a| a.version_code)
            .unwrap_or(0)
    }

    pub fn mark_config_updated(&self, key: ConfigKey, timestamp_ns: i64) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if !inner.last_update_per_config.contains_key(&key)
            && inner.last_update_per_config.len() >= MAX_CONFIG_TIMESTAMPS
        {
            if let Some(evict) = inner.last_update_per_config.keys().next().cloned() {
                inner.last_update_per_config.remove(&evict);
            }
        }
        inner.last_update_per_config.insert(key, timestamp_ns);
    }

    pub fn on_config_removed(&self, key: &ConfigKey) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.last_update_per_config.remove(key);
    }

    pub fn has_app(&self, uid: i32, package: &str) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let host_uid = inner.host_uid_or_self(uid);
        inner
            .apps
            .get(&(host_uid, package.to_owned()))
            .map(|a| !a.deleted)
            .unwrap_or(false)
    }

    pub fn write_proto(&self, writer: &mut ProtoWriter) {
        self.write_uid_mapping_proto(writer, true, true);
    }

    pub fn write_uid_mapping_proto(
        &self,
        writer: &mut ProtoWriter,
        include_version_strings: bool,
        include_installer: bool,
    ) {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());

        let mut installer_table: Vec<&str> = Vec::new();
        let mut installer_indices: FastMap<&str, u32> = FastMap::default();

        if include_installer {
            for app in inner.apps.values() {
                if !app.installer.is_empty()
                    && !installer_indices.contains_key(app.installer.as_str())
                {
                    let idx = installer_table.len() as u32;
                    installer_table.push(app.installer.as_str());
                    installer_indices.insert(app.installer.as_str(), idx);
                }
            }
        }

        let mut snap_writer = ProtoWriter::new();
        snap_writer.write_i64(
            uid_mapping_fields::SNAPSHOT_TIMESTAMP_NS,
            inner.last_snapshot_timestamp_ns,
        );

        for app in inner.apps.values() {
            let mut pkg_writer = ProtoWriter::new();
            pkg_writer.write_str(uid_mapping_fields::PKG_NAME, &app.package_name);
            pkg_writer.write_i64(uid_mapping_fields::PKG_VERSION, app.version_code);
            pkg_writer.write_i32(uid_mapping_fields::PKG_UID, app.uid);
            if app.deleted {
                pkg_writer.write_bool(uid_mapping_fields::PKG_DELETED, true);
            }
            pkg_writer.write_u64(
                uid_mapping_fields::PKG_NAME_HASH,
                hash_bytes_crc32c(app.package_name.as_bytes()),
            );

            if include_version_strings && !app.version_string.is_empty() {
                pkg_writer.write_str(
                    uid_mapping_fields::PKG_VERSION_STRING,
                    &app.version_string,
                );
                pkg_writer.write_u64(
                    uid_mapping_fields::PKG_VERSION_STRING_HASH,
                    hash_bytes_crc32c(app.version_string.as_bytes()),
                );
            }

            if include_installer && !app.installer.is_empty() {
                if let Some(&idx) = installer_indices.get(app.installer.as_str()) {
                    pkg_writer.write_u32(uid_mapping_fields::PKG_INSTALLER_INDEX, idx);
                } else {
                    pkg_writer.write_str(uid_mapping_fields::PKG_INSTALLER, &app.installer);
                }
                pkg_writer.write_u64(
                    uid_mapping_fields::PKG_INSTALLER_HASH,
                    hash_bytes_crc32c(app.installer.as_bytes()),
                );
            }

            if !app.cert_hash.is_empty() {
                pkg_writer.write_bytes(
                    uid_mapping_fields::PKG_TRUNCATED_CERT_HASH,
                    &app.cert_hash,
                );
            }

            snap_writer.write_bytes(
                uid_mapping_fields::SNAPSHOT_PACKAGE_INFO,
                pkg_writer.as_slice(),
            );
        }

        writer.write_bytes(uid_mapping_fields::SNAPSHOTS, snap_writer.as_slice());

        for ch in &inner.changes {
            let mut ch_writer = ProtoWriter::new();
            ch_writer.write_bool(uid_mapping_fields::CHANGE_DELETION, ch.deletion);
            ch_writer.write_i64(uid_mapping_fields::CHANGE_TIMESTAMP_NS, ch.timestamp_ns);
            ch_writer.write_str(uid_mapping_fields::CHANGE_APP, &ch.app);
            ch_writer.write_i32(uid_mapping_fields::CHANGE_UID, ch.uid);
            ch_writer.write_i64(uid_mapping_fields::CHANGE_NEW_VERSION, ch.new_version);
            ch_writer.write_i64(uid_mapping_fields::CHANGE_PREV_VERSION, ch.prev_version);
            ch_writer.write_u64(
                uid_mapping_fields::CHANGE_APP_HASH,
                hash_bytes_crc32c(ch.app.as_bytes()),
            );
            if include_version_strings {
                if !ch.prev_version_string.is_empty() {
                    ch_writer.write_str(
                        uid_mapping_fields::CHANGE_PREV_VERSION_STRING,
                        &ch.prev_version_string,
                    );
                    ch_writer.write_u64(
                        uid_mapping_fields::CHANGE_PREV_VERSION_STRING_HASH,
                        hash_bytes_crc32c(ch.prev_version_string.as_bytes()),
                    );
                }
                if !ch.new_version_string.is_empty() {
                    ch_writer.write_str(
                        uid_mapping_fields::CHANGE_NEW_VERSION_STRING,
                        &ch.new_version_string,
                    );
                    ch_writer.write_u64(
                        uid_mapping_fields::CHANGE_NEW_VERSION_STRING_HASH,
                        hash_bytes_crc32c(ch.new_version_string.as_bytes()),
                    );
                }
            }
            writer.write_bytes(uid_mapping_fields::CHANGES, ch_writer.as_slice());
        }

        if include_installer {
            for installer in installer_table {
                writer.write_u64(
                    uid_mapping_fields::INSTALLER_HASH,
                    hash_bytes_crc32c(installer.as_bytes()),
                );
                writer.write_str(uid_mapping_fields::INSTALLER_NAME, installer);
            }
        }
    }

    pub fn dump_text(&self) -> String {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut entries: Vec<&AppData> = inner.apps.values().collect();
        entries.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.package_name.cmp(&b.package_name)));

        let mut out = String::with_capacity(entries.len() * 64 + 128);
        let _ = writeln!(
            out,
            "UID Map (apps={}, isolated={}, changes={}, dropped_changes={}):",
            entries.len(),
            inner.isolated_to_host.len(),
            inner.changes.len(),
            inner.dropped_changes,
        );

        for app in entries {
            let _ = writeln!(
                out,
                "  {}: {} (v{} / \"{}\") installer=\"{}\" deleted={}",
                app.uid,
                app.package_name,
                app.version_code,
                app.version_string,
                app.installer,
                app.deleted,
            );
        }

        if !inner.isolated_to_host.is_empty() {
            let _ = writeln!(out, "Isolated UIDs:");
            let mut iso: Vec<(i32, i32)> =
                inner.isolated_to_host.iter().map(|(&k, &v)| (k, v)).collect();
            iso.sort_unstable_by_key(|&(iso_uid, _)| iso_uid);
            for (iso_uid, host_uid) in iso {
                let _ = writeln!(out, "  {iso_uid} -> {host_uid}");
            }
        }

        out
    }

    pub fn dump_summary(&self) -> String {
        self.dump_text()
    }

    pub fn app_count(&self) -> usize {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.apps.values().filter(|a| !a.deleted).count()
    }

    pub fn len(&self) -> usize {
        self.app_count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn parse_uid_data_proto(bytes: &[u8]) -> Result<Vec<AppData>, String> {
    let mut reader = ProtoReader::new(bytes);
    let mut out = Vec::new();

    while let Some((field_num, wire_type)) = reader.read_tag() {
        if field_num == uid_data_fields::APPLICATION_INFO && wire_type == 2 {
            let msg_bytes = reader.read_bytes().ok_or_else(|| "truncated ApplicationInfo".to_string())?;
            if out.len() < MAX_PACKAGES {
                out.push(parse_application_info(msg_bytes)?);
            }
        } else {
            reader.skip_field(wire_type).ok_or_else(|| "invalid wire type".to_string())?;
        }
    }

    Ok(out)
}

fn parse_application_info(bytes: &[u8]) -> Result<AppData, String> {
    let mut reader = ProtoReader::new(bytes);
    let mut app = AppData {
        uid: 0,
        package_name: String::new(),
        version_code: 0,
        version_string: String::new(),
        installer: String::new(),
        cert_hash: Vec::new(),
        deleted: false,
        installer_index: None,
    };

    while let Some((field_num, wire_type)) = reader.read_tag() {
        match (field_num, wire_type) {
            (uid_data_fields::UID, 0) => {
                app.uid = reader.read_varint().ok_or("bad uid")? as i32;
            }
            (uid_data_fields::VERSION, 0) => {
                app.version_code = reader.read_varint().ok_or("bad version")? as i64;
            }
            (uid_data_fields::VERSION_STRING, 2) => {
                app.version_string = reader.read_str().ok_or("bad version_string")?.to_owned();
            }
            (uid_data_fields::APP, 2) => {
                app.package_name = reader.read_str().ok_or("bad app")?.to_owned();
            }
            (uid_data_fields::INSTALLER, 2) => {
                app.installer = reader.read_str().ok_or("bad installer")?.to_owned();
            }
            (uid_data_fields::CERTIFICATE_HASH, 2) => {
                app.cert_hash = reader.read_bytes().ok_or("bad cert_hash")?.to_vec();
            }
            (uid_data_fields::INSTALLER_INDEX, 0) => {
                app.installer_index = Some(reader.read_varint().ok_or("bad installer_index")? as u32);
            }
            _ => {
                reader.skip_field(wire_type).ok_or("skip failed")?;
            }
        }
    }

    Ok(app)
}
