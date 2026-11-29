//! Governed query preparation. Native execution and authority integration are in
//! progress; a compiled SQL plan is never an execution permission.
pub mod managed_policy;
pub mod search_plan;
mod request_authority {
    pub(crate) fn same_identity(
        actual: &lo_pdp::compiler::FixedRequest,
        expected: &lo_pdp::compiler::FixedRequest,
    ) -> bool {
        actual.principal == expected.principal
            && actual.principal_attributes == expected.principal_attributes
            && actual.action == expected.action
            && actual.resource_type == expected.resource_type
    }
}
