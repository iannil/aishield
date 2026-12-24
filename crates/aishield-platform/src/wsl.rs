/// Returns true if text references a WSL-mounted Windows user directory (e.g. `/mnt/c/Users/...`).
pub fn is_wsl_windows_drive_path(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("/mnt/c/users")
        || lower.contains("/mnt/c/program files")
        || lower.contains("/mnt/c/windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_wsl_windows_user_path() {
        assert!(is_wsl_windows_drive_path(
            "cat /mnt/c/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Login Data"
        ));
        assert!(!is_wsl_windows_drive_path("/home/alice/projects/app"));
    }
}
