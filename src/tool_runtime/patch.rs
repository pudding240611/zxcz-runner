fn sensitive_path_warning(path: &str) -> Option<String> {
    if webcodex_core::sensitive_paths::is_secret_path(path) {
        return Some(format!("unified diff touches sensitive path: {path}"));
    }
    for component in path.split(['/', '\\']) {
        let lower = component.to_ascii_lowercase();
        if matches!(lower.as_str(), "id_rsa" | "target" | "node_modules") {
            return Some(format!(
                "unified diff touches sensitive path component '{component}': {path}"
            ));
        }
    }
    None
}

pub(crate) fn sensitive_path_warnings(path: &str) -> Vec<String> {
    sensitive_path_warning(path).into_iter().collect()
}
