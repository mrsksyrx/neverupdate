use winreg::enums::{RegType, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ};
use winreg::types::{FromRegValue, ToRegValue};
use winreg::RegKey;

use crate::error::Result;
use crate::guards::GuardPoint;
use crate::model::GuardPointStatus;
use crate::state::PersistedState;
use crate::ti_service::TiService;

const DISABLE_PREFIX: &str = "DISABLE:";
const SERVICES: [&str; 3] = ["WaaSMedicSvc", "UsoSvc", "uhssvc"];
const EXTRA_SERVICE: &str = "wuauserv";

pub struct ServiceGuard;

impl GuardPoint for ServiceGuard {
    fn id(&self) -> &'static str {
        "service_watchdog"
    }

    fn title(&self) -> &'static str {
        "干扰更新服务"
    }

    fn description(&self) -> &'static str {
        "禁用 WaaSMedicSvc / UsoSvc / uhssvc，并将 ImagePath 前置 DISABLE:"
    }

    fn interception_behavior(&self) -> Option<&'static str> {
        Some("系统试图重建更新服务")
    }

    fn check(&self, _state: &PersistedState) -> Result<GuardPointStatus> {
        let mut guarded = true;
        let mut detail = Vec::new();

        for service in SERVICES {
            let (ok, d) = check_single_service(service);
            guarded = guarded && ok;
            detail.push(d);
        }

        Ok(self.build_status(guarded, Some(detail.join(" | "))))
    }

    fn guard(&self, state: &mut PersistedState, ti: &TiService) -> Result<GuardPointStatus> {
        let mut errors = Vec::new();
        for service in SERVICES {
            if let Err(e) = guard_single_service(service, state, ti) {
                errors.push(format!("{service}: {e}"));
            }
        }
        let mut status = ti.as_admin(|| self.check(state))?;
        if !errors.is_empty() {
            let prev = status.message.unwrap_or_default();
            status.message = Some(format!("{prev} | WRITE_ERR: {}", errors.join("; ")));
        }
        Ok(status)
    }

    fn release(&self, state: &mut PersistedState, ti: &TiService) -> Result<GuardPointStatus> {
        let mut errors = Vec::new();
        for service in SERVICES {
            if let Err(e) = release_single_service(service, state, ti) {
                errors.push(format!("{service}: {e}"));
            }
        }
        let mut status = ti.as_admin(|| self.check(state))?;
        if !errors.is_empty() {
            let prev = status.message.unwrap_or_default();
            status.message = Some(format!("{prev} | WRITE_ERR: {}", errors.join("; ")));
        }
        Ok(status)
    }
}

pub fn extreme_disable_all_services(state: &mut PersistedState, ti: &TiService) {
    for service in SERVICES.iter().chain([EXTRA_SERVICE].iter()) {
        let _ = guard_single_service(service, state, ti);
    }
}

fn service_key_path(name: &str) -> String {
    format!("SYSTEM\\CurrentControlSet\\Services\\{name}")
}

fn service_exists(name: &str) -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(service_key_path(name), KEY_READ)
        .is_ok()
}

// ── typed registry string I/O ───────────────────────────────────────
//
// `RegKey::set_value` always writes REG_SZ, which silently downgrades the
// REG_EXPAND_SZ that the service manager relies on. A downgraded ImagePath
// keeps its literal `%systemroot%` token, so SCM looks for a file with that
// exact name and fails with ERROR_FILE_NOT_FOUND (2) — the service can no
// longer start, and Settings → Windows Update shows a generic error page.

fn read_string_value(key: &RegKey, name: &str) -> std::io::Result<(String, RegType)> {
    let raw = key.get_raw_value(name)?;
    Ok((String::from_reg_value(&raw)?, raw.vtype))
}

fn write_string_value(
    key: &RegKey,
    name: &str,
    value: &str,
    kind: &RegType,
) -> std::io::Result<()> {
    let mut raw = value.to_reg_value();
    raw.vtype = kind.clone();
    key.set_raw_value(name, &raw)
}

fn kind_code(kind: &RegType) -> u32 {
    if kind == &REG_EXPAND_SZ {
        REG_EXPAND_SZ as u32
    } else {
        REG_SZ as u32
    }
}

fn kind_from_code(code: u32) -> RegType {
    if code == REG_EXPAND_SZ as u32 {
        REG_EXPAND_SZ
    } else {
        REG_SZ
    }
}

fn kind_name(kind: &RegType) -> &'static str {
    if kind == &REG_EXPAND_SZ {
        "ExpandString"
    } else if kind == &REG_SZ {
        "String"
    } else {
        "Other"
    }
}

/// A value carrying `%VAR%` must stay REG_EXPAND_SZ. This also repairs state
/// written by older builds, where the kind was not recorded or was already
/// downgraded to REG_SZ.
fn resolve_kind(stored: Option<&u32>, value: &str, current: &RegType) -> RegType {
    let kind = match stored {
        Some(code) => kind_from_code(*code),
        None => current.clone(),
    };
    if kind == REG_SZ && value.contains('%') {
        REG_EXPAND_SZ
    } else {
        kind
    }
}

// ── guard points ────────────────────────────────────────────────────

fn check_single_service(name: &str) -> (bool, String) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = match hklm.open_subkey_with_flags(service_key_path(name), KEY_READ) {
        Ok(k) => k,
        Err(_) => return (true, format!("{name}: not installed")),
    };

    let n_start: u32 = key.get_value("Start").unwrap_or(3);
    let (img, kind) =
        read_string_value(&key, "ImagePath").unwrap_or_else(|_| (String::new(), REG_SZ));
    let prefixed = img.starts_with(DISABLE_PREFIX);
    let guarded = n_start == 4 && prefixed;

    let mut detail = format!(
        "{name}: Start={n_start}, Prefixed={prefixed}, Kind={}",
        kind_name(&kind)
    );
    if !prefixed && img.contains('%') && kind == REG_SZ {
        detail.push_str(", TYPE_BROKEN");
    }

    (guarded, detail)
}

fn guard_single_service(name: &str, state: &mut PersistedState, ti: &TiService) -> Result<()> {
    if !service_exists(name) {
        return Ok(());
    }
    let key = ti.open_key(&service_key_path(name), true)?;

    let n_start: u32 = key.get_value("Start").unwrap_or(3);
    state
        .service_start_backup
        .entry(name.to_string())
        .or_insert(n_start);
    key.set_value("Start", &4u32)?;

    let (img, kind) =
        read_string_value(&key, "ImagePath").unwrap_or_else(|_| (String::new(), REG_SZ));
    if !img.is_empty() && !img.starts_with(DISABLE_PREFIX) {
        state
            .service_image_path_backup
            .entry(name.to_string())
            .or_insert(img.clone());
        state
            .service_image_path_kind
            .entry(name.to_string())
            .or_insert(kind_code(&kind));
        write_string_value(&key, "ImagePath", &format!("{DISABLE_PREFIX}{img}"), &kind)?;
    }
    Ok(())
}

fn release_single_service(name: &str, state: &mut PersistedState, ti: &TiService) -> Result<()> {
    if !service_exists(name) {
        return Ok(());
    }
    let key = ti.open_key(&service_key_path(name), true)?;

    if let Some(v) = state.service_start_backup.get(name) {
        key.set_value("Start", v)?;
    } else {
        key.set_value("Start", &3u32)?;
    }

    let (img, current_kind) =
        read_string_value(&key, "ImagePath").unwrap_or_else(|_| (String::new(), REG_SZ));

    let target = state
        .service_image_path_backup
        .get(name)
        .cloned()
        .or_else(|| {
            img.starts_with(DISABLE_PREFIX)
                .then(|| img.trim_start_matches(DISABLE_PREFIX).to_string())
        });

    if let Some(value) = target {
        let kind = resolve_kind(
            state.service_image_path_kind.get(name),
            &value,
            &current_kind,
        );
        write_string_value(&key, "ImagePath", &value, &kind)?;
    }
    Ok(())
}
