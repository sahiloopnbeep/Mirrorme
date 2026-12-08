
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

        const secret = process.env.M_SESSION_SECRET;
        const supabaseUrl = process.env.SUPABASE_URL;
        const serviceKey = process.env.SUPABASESERVICEROLEKEY;

        if (!secret || !supabaseUrl || !serviceKey) {
            return res.status(500).json({
                error: "Server configuration error"
            });
        }

        const cookieHeader = req.headers.cookie || "";

        const sessionCookie = cookieHeader
            .split(";")
            .map(value => value.trim())
            .find(value =>
                value.startsWith("mirror_me_session=")
            );

        if (!sessionCookie) {
            return res.status(401).json({
                error: "Please sign in again"
            });
        }

        const session = sessionCookie.substring(
            "mirror_me_session=".length
        );

        const parts = session.split(".");

        if (parts.length !== 2) {
            return res.status(401).json({
                error: "Invalid session"
            });
        }

        const payloadString = parts[0];
        const suppliedSignature = parts[1];

        const expectedSignature = crypto
            .createHmac("sha256", secret)
            .update(payloadString)
            .digest("base64url");

        const suppliedBuffer = Buffer.from(
            suppliedSignature
        );

        const expectedBuffer = Buffer.from(
            expectedSignature
        );

        if (
            suppliedBuffer.length !== expectedBuffer.length ||
            !crypto.timingSafeEqual(
                suppliedBuffer,
                expectedBuffer
            )
        ) {
            return res.status(401).json({
                error: "Invalid session"
            });
        }

        let payload;

        try {
            payload = JSON.parse(
                Buffer.from(
                    payloadString,
                    "base64url"
                ).toString("utf8")
            );
        } catch {
            return res.status(401).json({
                error: "Invalid session"
            });
        }

        if (
            !payload.email ||
            !payload.exp ||
            payload.exp <= Date.now()
        ) {
            return res.status(401).json({
                error: "Session expired. Please sign in again."
            });
        }

        const memberUrl = new URL(
            "/rest/v1/member_calculations",
            supabaseUrl
        );

        memberUrl.searchParams.set("select", "id");
        memberUrl.searchParams.set(
            "email",
            "eq." + String(payload.email).trim().toLowerCase()
        );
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
                error: "Unable to verify member record"
            });
        }

        const members = await memberResponse.json();

        if (!Array.isArray(members) || members.length !== 1) {
            return res.status(409).json({
                error: "Member record is missing or ambiguous. Registration cannot continue."
            });
        }

        const token = crypto
            .randomBytes(32)
            .toString("base64url");

        const tokenHash = crypto
            .createHash("sha256")
            .update(token)
            .digest("hex");

        const expiresAt = new Date(
            Date.now() + 3 * 60 * 1000
        ).toISOString();

        const handoffResponse = await fetch(
            new URL(
                "/rest/v1/member_passkey_handoffs",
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
                    token_hash: tokenHash,
                    member_calculation_id: members[0].id,
                    expires_at: expiresAt
                })
            }
        );

        if (!handoffResponse.ok) {
            console.error(
                "Passkey handoff storage failed:",
                handoffResponse.status
            );

            return res.status(500).json({
                error: "Unable to prepare passkey registration"
            });
        }

        return res.status(200).json({
            success: true,
            registration_path:
                "/passkey-register.html?token=" +
                encodeURIComponent(token)
        });

    } catch (error) {
        console.error(
            "Passkey handoff error:",
            error.message
        );

        return res.status(500).json({
            error: "Unable to prepare passkey registration"
        });
    }
};
