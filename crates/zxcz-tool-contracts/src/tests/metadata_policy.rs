use super::*;

#[test]
fn tool_specs_annotations_are_canonical_semantic_projections() {
    use crate::metadata::{ToolEffect, ToolIdempotency};

    let mut specs = registered_tool_specs();
    specs.extend(exact_manifest_specialist_tool_specs());
    for spec in &specs {
        let metadata = lookup_tool_metadata(&spec.name)
            .unwrap_or_else(|| panic!("{} missing metadata", spec.name));
        let annotations = spec
            .annotations
            .as_object()
            .unwrap_or_else(|| panic!("{} annotations must be an object", spec.name));
        for field in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            assert!(
                annotations.contains_key(field),
                "{} missing annotation {}",
                spec.name,
                field
            );
        }
        assert_eq!(
            annotations["readOnlyHint"],
            metadata.effect.read_only_hint(),
            "{} readOnlyHint must derive from Effect",
            spec.name
        );
        assert_eq!(
            annotations["destructiveHint"], metadata.destructive,
            "{} destructiveHint must derive from canonical metadata",
            spec.name
        );
        assert_eq!(
            annotations["idempotentHint"],
            metadata.idempotency.mcp_hint(),
            "{} idempotentHint must derive from Idempotency",
            spec.name
        );
        assert_eq!(
            annotations["openWorldHint"], metadata.shell_like,
            "{} openWorldHint must remain independent from effect/approval",
            spec.name
        );
    }

    let cases = [
        ("read_files", ToolEffect::Observe, ToolIdempotency::PureRead),
        (
            "stop_job",
            ToolEffect::Mutate,
            ToolIdempotency::DesiredState,
        ),
        (
            "fence_execution_requests",
            ToolEffect::Mutate,
            ToolIdempotency::Keyed,
        ),
        (
            "reload_runner_config",
            ToolEffect::Mutate,
            ToolIdempotency::FencedReplay,
        ),
        (
            "write_project_file",
            ToolEffect::Mutate,
            ToolIdempotency::NonIdempotent,
        ),
    ];
    for (name, effect, idempotency) in cases {
        let metadata = lookup_tool_metadata(name).unwrap();
        assert_eq!(metadata.effect, effect, "{name}");
        assert_eq!(metadata.idempotency, idempotency, "{name}");
        let annotations = &spec_named(&specs, name).annotations;
        assert_eq!(
            annotations["readOnlyHint"],
            effect == ToolEffect::Observe,
            "{name}"
        );
        assert_eq!(
            annotations["idempotentHint"],
            idempotency.mcp_hint(),
            "{name}"
        );
    }

    for name in [
        "apply_patch",
        "edit_project_files",
        "write_project_file",
        "delete_project_files",
        "restore_git_paths",
        "discard_untracked",
    ] {
        let metadata = lookup_tool_metadata(name).unwrap();
        assert!(metadata.destructive, "{name}");
        assert_eq!(
            spec_named(&specs, name).annotations["destructiveHint"],
            true,
            "{name} may replace, restore, delete, or discard existing state"
        );
    }

    assert_eq!(
        spec_named(&specs, "run_shell").annotations["openWorldHint"],
        true
    );
    assert_eq!(
        spec_named(&specs, "delete_project_files").annotations["destructiveHint"],
        true
    );
}
