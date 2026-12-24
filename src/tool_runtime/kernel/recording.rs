//! Scope check and canonical ToolCall parsing before dispatch.

use super::{
    check_runtime_tool_scope, ToolCallContext, ToolCallErrorStatus, ToolCallOutcome,
    ToolCallRequest,
};
use crate::tool_runtime::ToolCall;

pub(super) struct PreparedInvocation {
    pub call: ToolCall,
    pub input_normalization: Option<webcodex_tool_contracts::ToolInputNormalizationCode>,
    pub expectation: crate::tool_runtime::process::RunProcessExpectation,
}

impl PreparedInvocation {
    pub(super) fn prepare(
        request: &ToolCallRequest,
        context: ToolCallContext<'_>,
    ) -> Result<Self, ToolCallOutcome> {
        if let Err(error_status) = check_runtime_tool_scope(context.auth, &request.tool_name) {
            return Err(ToolCallOutcome::rejected(error_status));
        }

        crate::tool_request_trace::capture_effective_arguments(
            &request.tool_name,
            &request.arguments,
        );
        let expectation = crate::tool_runtime::process::RunProcessExpectation::from_arguments(
            &request.tool_name,
            &request.arguments,
        );
        let (call, input_normalization) = ToolCall::from_tool_name_with_normalization(
            &request.tool_name,
            request.arguments.clone(),
        )
        .map_err(|message| {
            ToolCallOutcome::rejected(ToolCallErrorStatus::InvalidArguments { message })
        })?;

        Ok(Self {
            call,
            input_normalization,
            expectation,
        })
    }
}
