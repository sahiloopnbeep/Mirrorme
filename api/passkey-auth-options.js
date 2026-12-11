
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
        const email = body.email;

        if (
            typeof email !== "string" ||
            email.trim().length < 5 ||
            email.trim().length > 254
        ) {
            return res.status(400).json({
                error: "A valid email address is required"
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

        const memberUrl = new URL(
            "/rest/v1/member_calculations",
            supabaseUrl
        );

        memberUrl.searchParams.set("select", "id,email");
        memberUrl.searchParams.set("email", "eq." + normalizedEmail);
        memberUrl.searchParams.set("limit", "2");

        const memberResponse = await fetch(memberUrl.toString(), {
            headers: {
                apikey: serviceKey,
                Authorization: "Bearer " + serviceKey
            }
        });

        if (!memberResponse.ok) {
            return res.status(500).json({
                error: "Unable to prepare passkey sign-in"
            });
        }

        const members = await memberResponse.json();

        if (!Array.isArray(members) || members.length !== 1) {
            return res.status(401).json({
                error: "Unable to start passkey sign-in. Check the email or complete passkey registration."
            });
        }

        const memberId = String(members[0].id);

        const passkeysUrl = new URL(
            "/rest/v1/member_passkeys",
            supabaseUrl
        );

        passkeysUrl.searchParams.set(
            "select",
            "credential_id,transports"
        );

        passkeysUrl.searchParams.set(
            "member_calculation_id",
            "eq." + memberId
        );

        const passkeysResponse = await fetch(
            passkeysUrl.toString(),
            {
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey
                }
            }
        );

        if (!passkeysResponse.ok) {
            return res.status(500).json({
                error: "Unable to retrieve registered passkeys"
            });
        }

        const passkeys = await passkeysResponse.json();

        if (!Array.isArray(passkeys) || passkeys.length === 0) {
            return res.status(401).json({
                error: "Unable to start passkey sign-in. Check the email or complete passkey registration."
            });
        }

        const { generateAuthenticationOptions } =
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

        const options = await generateAuthenticationOptions({
            rpID: originUrl.hostname,
            allowCredentials: passkeys.map(passkey => ({
                id: passkey.credential_id,
                transports: passkey.transports || []
            })),
            userVerification: "required"
        });

        const challengeToken = crypto
            .randomBytes(32)
            .toString("base64url");

        const challengeTokenHash = crypto
            .createHash("sha256")
            .update(challengeToken)
            .digest("hex");

        const expiresAt = new Date(
            Date.now() + 5 * 60 * 1000
        ).toISOString();

        const challengeResponse = await fetch(
            new URL(
                "/rest/v1/member_passkey_authentication_challenges",
                supabaseUrl
            ).toString(),
            {
                method: "POST",
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey,
                    "Content-Type": "application/json",
                    Prefer: "return=minimal"
                },
                body: JSON.stringify({
                    challenge_token_hash: challengeTokenHash,
                    member_calculation_id: memberId,
                    challenge: options.challenge,
                    expires_at: expiresAt
                })
            }
        );

        if (!challengeResponse.ok) {
            console.error(
                "Authentication challenge storage failed:",
                challengeResponse.status
            );

            return res.status(500).json({
                error: "Unable to prepare authentication challenge"
            });
        }

        return res.status(200).json({
            success: true,
            options: options,
            challenge_token: challengeToken
        });

    } catch (error) {
        console.error(
            "Passkey authentication options error:",
            error.message
        );

        return res.status(500).json({
            error: "Unable to generate passkey sign-in options"
        });
    }
};
