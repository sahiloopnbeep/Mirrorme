
module.exports = async function handler(req, res) {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");

    if (req.method !== "POST") {
        return res.status(405).json({
            error: "Method not allowed"
        });
    }

    try {
        const crypto = require("node:crypto");

        const isPreview = process.env.VERCEL_ENV === "preview";

        const supabaseUrl = isPreview
            ? process.env.SUPABASE_URL_PREVIEW
            : process.env.SUPABASE_URL;

        const serviceKey = isPreview
            ? process.env.SUPABASE_SERVICE_ROLE_KEY_PREVIEW
            : process.env.SUPABASESERVICEROLEKEY;

        const sessionSecret = isPreview
    ? process.env.M_SESSION_TICKET_PREVIEW
    : process.env.M_SESSION_SECRET;

        if (!supabaseUrl || !serviceKey || !sessionSecret) {
            return res.status(500).json({
                error: "Server configuration error"
            });
        }

        const body = req.body || {};
        const challengeToken = body.challenge_token;
        const credentialResponse = body.credential;

        if (
            typeof challengeToken !== "string" ||
            challengeToken.length < 30 ||
            challengeToken.length > 200 ||
            !credentialResponse ||
            typeof credentialResponse !== "object" ||
            credentialResponse.type !== "public-key" ||
            typeof credentialResponse.id !== "string"
        ) {
            return res.status(400).json({
                error: "Invalid authentication response"
            });
        }

        const requestOrigin = req.headers.origin || "";
        const requestHost = String(req.headers.host || "")
            .toLowerCase()
            .split(":")[0];

        let originUrl;

        try {
            originUrl = new URL(requestOrigin);
        } catch {
            return res.status(403).json({
                error: "Invalid authentication origin"
            });
        }

        if (
            originUrl.protocol !== "https:" ||
            originUrl.hostname.toLowerCase() !== requestHost
        ) {
            return res.status(403).json({
                error: "Authentication origin could not be verified"
            });
        }

        const challengeTokenHash = crypto
            .createHash("sha256")
            .update(challengeToken)
            .digest("hex");

        const challengeUrl = new URL(
            "/rest/v1/member_passkey_authentication_challenges",
            supabaseUrl
        );

        challengeUrl.searchParams.set(
            "challenge_token_hash",
            "eq." + challengeTokenHash
        );

        challengeUrl.searchParams.set(
            "consumed_at",
            "is.null"
        );

        challengeUrl.searchParams.set(
            "expires_at",
            "gt." + new Date().toISOString()
        );

        const consumeResponse = await fetch(
            challengeUrl.toString(),
            {
                method: "PATCH",
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey,
                    "Content-Type": "application/json",
                    Prefer: "return=representation"
                },
                body: JSON.stringify({
                    consumed_at: new Date().toISOString()
                })
            }
        );

        if (!consumeResponse.ok) {
            return res.status(500).json({
                error: "Unable to validate authentication challenge"
            });
        }

        const consumedChallenges = await consumeResponse.json();

        if (
            !Array.isArray(consumedChallenges) ||
            consumedChallenges.length !== 1
        ) {
            return res.status(401).json({
                error: "Authentication challenge is invalid or expired. Please try again."
            });
        }

        const savedChallenge = consumedChallenges[0];
        const memberId = String(
            savedChallenge.member_calculation_id
        );

        const passkeyUrl = new URL(
            "/rest/v1/member_passkeys",
            supabaseUrl
        );

        passkeyUrl.searchParams.set(
            "select",
            "id,credential_id,public_key,counter,transports"
        );

        passkeyUrl.searchParams.set(
            "member_calculation_id",
            "eq." + memberId
        );

        passkeyUrl.searchParams.set(
            "credential_id",
            "eq." + credentialResponse.id
        );

        const passkeyResponse = await fetch(
            passkeyUrl.toString(),
            {
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey
                }
            }
        );

        if (!passkeyResponse.ok) {
            return res.status(500).json({
                error: "Unable to retrieve registered passkey"
            });
        }

        const passkeys = await passkeyResponse.json();

        if (
            !Array.isArray(passkeys) ||
            passkeys.length !== 1 ||
            typeof passkeys[0].public_key !== "string"
        ) {
            return res.status(401).json({
                error: "This passkey is not registered to this member"
            });
        }

        const savedPasskey = passkeys[0];

        const { verifyAuthenticationResponse } =
            await import("@simplewebauthn/server");

        let verification;

        try {
            verification = await verifyAuthenticationResponse({
                response: credentialResponse,
                expectedChallenge: savedChallenge.challenge,
                expectedOrigin: originUrl.origin,
                expectedRPID: originUrl.hostname,
                credential: {
                    id: savedPasskey.credential_id,
                    publicKey: Buffer.from(
                        savedPasskey.public_key,
                        "base64"
                    ),
                    counter: Number(savedPasskey.counter),
                    transports: savedPasskey.transports || []
                },
                requireUserVerification: true
            });
        } catch (error) {
            console.error(
                "Passkey authentication verification failed:",
                error.message
            );

            return res.status(401).json({
                error: "Passkey verification failed"
            });
        }

        if (!verification.verified) {
            return res.status(401).json({
                error: "Passkey could not be verified"
            });
        }

        const newCounter = Number(
            verification.authenticationInfo.newCounter
        );

        if (
            !Number.isSafeInteger(newCounter) ||
            newCounter < 0
        ) {
            return res.status(401).json({
                error: "Invalid authenticator counter"
            });
        }

        const counterUpdateUrl = new URL(
            "/rest/v1/member_passkeys",
            supabaseUrl
        );

        counterUpdateUrl.searchParams.set(
            "id",
            "eq." + savedPasskey.id
        );

        const counterUpdateResponse = await fetch(
            counterUpdateUrl.toString(),
            {
                method: "PATCH",
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey,
                    "Content-Type": "application/json",
                    Prefer: "return=representation"
                },
                body: JSON.stringify({
                    counter: newCounter
                })
            }
        );

        if (!counterUpdateResponse.ok) {
            return res.status(500).json({
                error: "Unable to update authenticator record"
            });
        }

        const updatedPasskeys =
            await counterUpdateResponse.json();

        if (
            !Array.isArray(updatedPasskeys) ||
            updatedPasskeys.length !== 1
        ) {
            return res.status(500).json({
                error: "Unable to confirm authenticator update"
            });
        }

        const memberUrl = new URL(
            "/rest/v1/member_calculations",
            supabaseUrl
        );

        memberUrl.searchParams.set("select", "email");
        memberUrl.searchParams.set("id", "eq." + memberId);
        memberUrl.searchParams.set("limit", "2");

        const memberResponse = await fetch(
            memberUrl.toString(),
            {
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey
                }
            }
        );

        if (!memberResponse.ok) {
            return res.status(500).json({
                error: "Unable to verify member account"
            });
        }

        const members = await memberResponse.json();

        if (
            !Array.isArray(members) ||
            members.length !== 1 ||
            typeof members[0].email !== "string"
        ) {
            return res.status(401).json({
                error: "Member account could not be verified"
            });
        }

        const normalizedEmail =
            members[0].email.trim().toLowerCase();

        const payload = {
            email: normalizedEmail,
            exp: Date.now() + 8 * 60 * 60 * 1000
        };

        const payloadString = Buffer
            .from(JSON.stringify(payload))
            .toString("base64url");

        const signature = crypto
            .createHmac("sha256", sessionSecret)
            .update(payloadString)
            .digest("base64url");

        const session = payloadString + "." + signature;

        res.setHeader(
            "Set-Cookie",
            "mirror_me_session=" +
            session +
            "; HttpOnly; Secure; SameSite=None; Partitioned; Path=/; Max-Age=28800"
        );

        return res.status(200).json({
            success: true
        });

    } catch (error) {
        console.error(
            "Passkey authentication error:",
            error.message
        );

        return res.status(500).json({
            error: "Unable to complete passkey sign-in"
        });
    }
};
