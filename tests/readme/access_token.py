import os

import emailauthn

verifier = emailauthn.TokenVerifier(os.environ["EMAILAUTHN_ISSUER"])


def verify_access_token(access_token: str) -> tuple[emailauthn.AccessTokenClaims, str, str]:
    claims = verifier.verify(access_token)
    user = emailauthn.user_name(verifier.project, claims.sub)
    session = emailauthn.session_name(verifier.project, claims.sub, claims.sid)
    return claims, user, session
