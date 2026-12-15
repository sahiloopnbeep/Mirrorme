
const crypto = require("node:crypto");

module.exports = async function handler(req, res) {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");

    const allowedOrigin = process.env.BIO_AUTH_ALLOWED_ORIGIN;

    if (!allowedOrigin) {
        return res.status(500).json({
            error: "Authentication configuration error"
        });
    }

    let origin;
    let trustedOrigin;

    try {
        origin = new URL(req.headers.origin || "").origin;
        trustedOrigin = new URL(allowedOrigin).origin;
    } catch {
        return res.status(403).json({
            error: "Invalid request origin"
        });
    }

    if (origin !== trustedOrigin) {
        return res.status(403).json({
            error: "Untrusted authentication origin"
        });
    }

    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Vary", "Origin");

    if (req.method === "OPTIONS") {
        return res.status(204).end();
    }

    if (req.method !== "POST") {
        return res.status(405).json({
            error: "Method not allowed"
        });
    }

    if (!req.headers["content-type"]?.includes("application/json")) {
        return res.status(415).json({
            error: "Content-Type must be application/json"
        });
    }

    try {
       const supabaseUrl = process.env.SUPABASE_URL_PREVIEW;
const serviceKey = process.env.SUPABASESERVICEROLEKEY_PREVIEW;
const sessionSecret = process.env.M_SESSION_SECRET_PREVIEW;

        if (!supabaseUrl || !serviceKey || !sessionSecret) {
            return res.status(500).json({
                error: "Server configuration error"
            });
        }

        const ticket = req.body?.portal_ticket;

        if (
            typeof ticket !== "string" ||
            !/^[A-Za-z0-9_-]{43}$/.test(ticket)
        ) {
            return res.status(400).json({
                error: "Invalid login ticket"
            });
        }

        const ticketHash = crypto
            .createHash("sha256")
            .update(ticket)
            .digest("hex");

        const consumeResponse = await fetch(
            new URL(
                "/rest/v1/rpc/consume_bio_auth_portal_ticket",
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
                    p_ticket_hash: ticketHash
                })
            }
        );

        if (!consumeResponse.ok) {
            console.error(
                "Portal ticket consumption failed:",
                await consumeResponse.text()
            );

            return res.status(500).json({
                error: "Unable to verify login ticket"
            });
        }

        const members = await consumeResponse.json();

        if (
            !Array.isArray(members) ||
            members.length !== 1 ||
            typeof members[0].member_email !== "string"
        ) {
            return res.status(401).json({
                error: "Login ticket is invalid, expired or already used"
            });
        }

        const email = members[0].member_email
            .trim()
            .toLowerCase();

        if (!email) {
            return res.status(401).json({
                error: "Member identity could not be verified"
            });
        }

        const payload = {
            email,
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
            "Bio Auth Portal login error:",
            error.message
        );

        return res.status(500).json({
            error: "Unable to complete Portal login"
        });
    }
};
