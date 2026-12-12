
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

        if (!supabaseUrl || !serviceKey) {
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
                error: "Invalid registration response"
            });
        }

        const challengeTokenHash = crypto
            .createHash("sha256")
            .update(challengeToken)
            .digest("hex");

        const challengeUrl = new URL(
            "/rest/v1/member_passkey_registration_challenges",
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
                error: "Unable to validate registration challenge"
            });
        }

        const consumedChallenges = await consumeResponse.json();

        if (
            !Array.isArray(consumedChallenges) ||
            consumedChallenges.length !== 1
        ) {
            return res.status(401).json({
                error: "Registration challenge is invalid or expired. Please start again."
            });
        }

        const savedChallenge = consumedChallenges[0];

        const { verifyRegistrationResponse } =
            await import("@simplewebauthn/server");

        const requestOrigin = req.headers.origin || "";
        const requestHost = String(req.headers.host || "")
            .toLowerCase()
            .split(":")[0];

        let originUrl;

        try {
            originUrl = new URL(requestOrigin);
        } catch {
            return res.status(403).json({
                error: "Invalid registration origin"
            });
        }

        if (
            originUrl.protocol !== "https:" ||
            originUrl.hostname.toLowerCase() !== requestHost
        ) {
            return res.status(403).json({
                error: "Registration origin could not be verified"
            });
        }

        let verification;

        try {
            verification = await verifyRegistrationResponse({
                response: credentialResponse,
                expectedChallenge: savedChallenge.challenge,
                expectedOrigin: originUrl.origin,
                expectedRPID: originUrl.hostname,
                requireUserVerification: true
            });
        } catch (error) {
            console.error(
                "Passkey verification failed:",
                error.message
            );

            return res.status(400).json({
                error: "Passkey verification failed. Please start registration again."
            });
        }

        if (!verification.verified) {
            return res.status(400).json({
                error: "Passkey could not be verified"
            });
        }

        const registrationInfo = verification.registrationInfo;
        const credential = registrationInfo.credential;

        const publicKeyBase64 = Buffer
            .from(credential.publicKey)
            .toString("base64");

        const transports =
            credential.transports ||
            credentialResponse.response.transports ||
            [];

        const passkeyUrl = new URL(
            "/rest/v1/member_passkeys",
            supabaseUrl
        );

        const saveResponse = await fetch(
            passkeyUrl.toString(),
            {
                method: "POST",
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey,
                    "Content-Type": "application/json",
                    Prefer: "return=minimal"
                },
                body: JSON.stringify({
                    member_calculation_id:
                        savedChallenge.member_calculation_id,
                    credential_id: credential.id,
                    public_key: publicKeyBase64,
                    counter: credential.counter,
                    transports: transports,
                    device_type:
                        registrationInfo.credentialDeviceType,
                    backed_up:
                        registrationInfo.credentialBackedUp
                })
            }
        );

        if (!saveResponse.ok) {
            console.error(
                "Passkey storage failed:",
                saveResponse.status
            );

            if (saveResponse.status === 409) {
                return res.status(409).json({
                    error: "This passkey is already registered"
                });
            }

            return res.status(500).json({
                error: "Unable to save passkey"
            });
        }

        return res.status(200).json({
            success: true,
            message: "Passkey registered successfully"
        });

    } catch (error) {
        console.error(
            "Passkey registration verification error:",
            error.message
        );

        return res.status(500).json({
            error: "Unable to complete passkey registration"
        });
    }
};
