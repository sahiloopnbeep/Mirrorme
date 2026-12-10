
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
        const handoffToken = body.handoff_token;

        if (
            typeof handoffToken !== "string" ||
            handoffToken.length < 30 ||
            handoffToken.length > 200
        ) {
            return res.status(400).json({
                error: "Invalid registration request"
            });
        }

        const handoffHash = crypto
            .createHash("sha256")
            .update(handoffToken)
            .digest("hex");

        const consumeResponse = await fetch(
            new URL(
                "/rest/v1/rpc/consume_member_passkey_handoff",
                supabaseUrl
            ).toString(),
            {
                method: "POST",
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey,
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    p_token_hash: handoffHash
                })
            }
        );

        if (!consumeResponse.ok) {
            return res.status(500).json({
                error: "Unable to validate registration request"
            });
        }

        const consumedMemberId = await consumeResponse.json();

        if (
            consumedMemberId === null ||
            consumedMemberId === undefined ||
            !/^\d+$/.test(String(consumedMemberId))
        ) {
            return res.status(401).json({
                error: "Registration link is invalid or expired. Please start again."
            });
        }

        const memberId = String(consumedMemberId);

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
                error: "Unable to check existing passkeys"
            });
        }

        const existingPasskeys = await passkeysResponse.json();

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

const rpID = originUrl.hostname;
        const { generateRegistrationOptions } =
            await import("@simplewebauthn/server");

        const options = await generateRegistrationOptions({
            rpName: "Dietologics",
            rpID: rpID,
            userName: "member-" + memberId,
            userDisplayName: "Dietologics Member",
            attestationType: "none",
            excludeCredentials: existingPasskeys.map(passkey => ({
                id: passkey.credential_id,
                transports: passkey.transports || []
            })),
            authenticatorSelection: {
    residentKey: "preferred",
    userVerification: "required",
    authenticatorAttachment: "platform"
}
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
                "/rest/v1/member_passkey_registration_challenges",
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
                "Registration challenge storage failed:",
                challengeResponse.status
            );

            return res.status(500).json({
                error: "Unable to prepare registration challenge"
            });
        }

        return res.status(200).json({
            success: true,
            options: options,
            challenge_token: challengeToken
        });

    } catch (error) {
        console.error(
            "Passkey registration options error:",
            error.message
        );

        return res.status(500).json({
            error: "Unable to generate registration options"
        });
    }
};
