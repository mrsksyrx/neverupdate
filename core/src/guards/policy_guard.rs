use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

use crate::error::Result;
use crate::guards::GuardPoint;
use crate::model::GuardPointStatus;
use crate::state::PersistedState;
use crate::ti_service::TiService;

const KEY_WU: &str = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate";
const KEY_WU_AU: &str = "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU";
const KEY_POLICY_UPDATE_DEVICE: &str =
    "SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\Update";

pub struct PolicyGuard;

impl GuardPoint for PolicyGuard {
    fn id(&self) -> &'static str {
        "group_policy"
    }

    fn title(&self) -> &'static str {
        "组策略"
    }

    fn description(&self) -> &'static str {
        "配置自动更新=禁用，删除访问更新功能=启用"
    }

    fn interception_behavior(&self) -> Option<&'static str> {
        Some("系统试图暗改组策略以恢复更新")
    }

    fn check(&self, _state: &PersistedState) -> Result<GuardPointStatus> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

        let v1: u32 = hklm
            .open_subkey_with_flags(KEY_WU_AU, KEY_READ)
            .ok()
            .and_then(|k| k.get_value("NoAutoUpdate").ok())
            .unwrap_or(0);
        let v2: u32 = hklm
            .open_subkey_with_flags(KEY_WU, KEY_READ)
            .ok()
            .and_then(|k| k.get_value("DisableWindowsUpdateAccess").ok())
            .unwrap_or(0);
        let v3: u32 = hklm
            .open_subkey_with_flags(KEY_POLICY_UPDATE_DEVICE, KEY_READ)
            .ok()
            .and_then(|k| k.get_value("SetDisableUXWUAccess").ok())
            .unwrap_or(0);

        let guarded = v1 == 1 && v2 == 1 && v3 == 1;
        let msg = format!(
            "NoAutoUpdate={v1}, DisableWindowsUpdateAccess={v2}, SetDisableUXWUAccess={v3}"
        );

        Ok(self.build_status(guarded, Some(msg)))
    }

    fn guard(&self, _state: &mut PersistedState, ti: &TiService) -> Result<GuardPointStatus> {
        let k_wu = ti.create_key(KEY_WU)?;
        let k_au = ti.create_key(KEY_WU_AU)?;
        let k_dev = ti.create_key(KEY_POLICY_UPDATE_DEVICE)?;

        k_au.set_value("NoAutoUpdate", &1u32)?;
        k_au.set_value("AUOptions", &1u32)?;
        k_wu.set_value("DisableWindowsUpdateAccess", &1u32)?;
        k_dev.set_value("SetDisableUXWUAccess", &1u32)?;

        ti.as_admin(|| self.check(_state))
    }

    fn release(&self, _state: &mut PersistedState, ti: &TiService) -> Result<GuardPointStatus> {
        // Delete the values `guard` created rather than zeroing them:
        // `AUOptions=3` and `DisableWindowsUpdateAccess=0` are still policy
        // values that override the user's own Windows Update settings, and
        // none of them exist on a stock system.
        if let Ok(k) = ti.open_key(KEY_WU, true) {
            let _ = k.delete_value("DisableWindowsUpdateAccess");
        }
        if let Ok(k) = ti.open_key(KEY_WU_AU, true) {
            let _ = k.delete_value("NoAutoUpdate");
            let _ = k.delete_value("AUOptions");
        }
        if let Ok(k) = ti.open_key(KEY_POLICY_UPDATE_DEVICE, true) {
            let _ = k.delete_value("SetDisableUXWUAccess");
        }

        // `guard` fabricated these policy keys; drop them once empty so the
        // hive matches a stock install again. `AU` goes first because it is a
        // subkey of the `WindowsUpdate` key.
        let _ = ti.delete_key_if_empty(KEY_WU_AU);
        let _ = ti.delete_key_if_empty(KEY_WU);

        ti.as_admin(|| self.check(_state))
    }
}
