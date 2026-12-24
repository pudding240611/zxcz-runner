use super::*;

#[test]
fn read_files_output_schema_rejects_sparse_item_over_default_limit() {
    let schema = crate::tool_runtime::registry::output_schema_for_tool("read_files");
    let default_limit = webcodex_workspace::file_read_range::EffectiveRange::new(None, None).limit;
    let sparse_batch_over_default_limit = json!({
        "success": true,
        "output": {
            "items": [{
                "index": 0,
                "path": "src/lib.rs",
                "success": true,
                "output": {
                    "text": "hello",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "total_lines": default_limit + 1
                },
                "error": null
            }]
        },
        "error": null
    });
    assert!(
        crate::test_support::validate_schema_instance_for_test(
            &sparse_batch_over_default_limit,
            &schema,
        )
        .is_err(),
        "complete sparse read_files item cannot claim more lines than the default range can return"
    );
}
