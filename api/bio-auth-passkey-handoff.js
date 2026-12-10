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

        const authorization = req.headers.authorization || "";
        const accessToken = authorization.startsWith("Bearer ")
            ? authorization.slice(7)
            : "";

        if (
            typeof accessToken !== "string" ||
            accessToken.length < 30
        ) {
            return res.status(401).json({
                error: "Authentication required"
            });
        }

        const authResponse = await fetch(
            new URL("/auth/v1/user", supabaseUrl).toString(),
            {
                headers: {
                    apikey: "sb_publishable_G9Athn6C6Pjmdj3P5tGPaw_CmUuxs54",
                    Authorization: "Bearer " + accessToken
                }
            }
        );

        if (!authResponse.ok) {
            return res.status(401).json({
                error: "Unable to verify your Bio Authentication identity"
            });
        }

        const authUser = await authResponse.json();

        if (
            !authUser.id ||
            !authUser.email ||
            !authUser.email_confirmed_at
        ) {
            return res.status(403).json({
                error: "Verified email authentication is required"
            });
        }

        const email = authUser.email.trim().toLowerCase();

        const enrollmentUrl = new URL(
            "/rest/v1/bio_auth_enrollments",
            supabaseUrl
        );

        enrollmentUrl.searchParams.set(
            "select",
            "id,email,auth_user_id,status"
        );

        enrollmentUrl.searchParams.set(
            "auth_user_id",
            "eq." + authUser.id
        );

        enrollmentUrl.searchParams.set(
            "email",
            "eq." + email
        );

        enrollmentUrl.searchParams.set("limit", "2");

        const enrollmentResponse = await fetch(
            enrollmentUrl.toString(),
            {
                headers: {
                    apikey: serviceKey,
                    Authorization: "Bearer " + serviceKey
                }
            }
        );

        if (!enrollmentResponse.ok) {
            return res.status(500).json({
                error: "Unable to verify Bio Authentication enrollment"
            });
        }

        const enrollments = await enrollmentResponse.json();

        if (
            !Array.isArray(enrollments) ||
            enrollments.length !== 1
        ) {
            return res.status(409).json({
                error: "A unique verified Bio Authentication enrollment could not be found."
            });
        }

        const memberUrl = new URL(
            "/rest/v1/member_calculations",
            supabaseUrl
        );

        memberUrl.searchParams.set("select", "id");

        memberUrl.searchParams.set(
            "email",
            "eq." + email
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
                error: "Unable to verify your Body Balance member record"
            });
        }

        const members = await memberResponse.json();

        if (
            !Array.isArray(members) ||
            members.length !== 1
        ) {
            return res.status(409).json({
                error: "A unique Body Balance member record could not be found. Passkey registration cannot continue."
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
                "Bio Auth passkey handoff storage failed:",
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
            "Bio Auth passkey handoff error:",
            error.message
        );

        return res.status(500).json({
            error: "Unable to prepare passkey registration"
        });
    }
};
