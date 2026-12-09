# Keycloak 26.8.x hardware-key-only policy, consumed by scripts/keycloak.py.
# Export into a private file. Preparation does not bind the strict browser flow.
# Choose the stable Keycloak hostname before enrolling any credentials.
let rp_id = "localhost" in
{
  webAuthnPolicyPasswordlessRpEntityName = "Lookout analysts",
  webAuthnPolicyPasswordlessRpId = rp_id,
  webAuthnPolicyPasswordlessSignatureAlgorithms = ["ES384"],
  webAuthnPolicyPasswordlessAttestationConveyancePreference = "none",
  webAuthnPolicyPasswordlessAuthenticatorAttachment = "cross-platform",
  webAuthnPolicyPasswordlessResidentKey = "required",
  webAuthnPolicyPasswordlessUserVerificationRequirement = "required",
  webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister = true,
  webAuthnPolicyPasswordlessAcceptableAaguids = [],
  webAuthnPolicyPasswordlessExtraOrigins = [],
  registrationAllowed = false,
  resetPasswordAllowed = false,
  rememberMe = false,
}
