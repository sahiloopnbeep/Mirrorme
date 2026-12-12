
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

        if (accessToken.length < 30) {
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
            "id,email,auth_user_id,status,member_calculation_id"
        );
        enrollmentUrl.searchParams.set(
            "auth_user_id",
            "eq." + authUser.id
        );
        enrollmentUrl.searchParams.set("email", "eq." + email);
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
            enrollments.length !== 1 ||
            enrollments[0].status !== "email_verified"
        ) {
            return res.status(409).json({
                error: "A unique verified Bio Authentication enrollment could not be found."
            });
        }

        const enrollment = enrollments[0];

        let memberCalculationId =
            enrollment.member_calculation_id;

        if (!memberCalculationId) {

            const findMember = async () => {
                const url = new URL(
                    "/rest/v1/member_calculations",
                    supabaseUrl
                );

                url.searchParams.set("select", "id");
                url.searchParams.set("email", "eq." + email);
                url.searchParams.set("limit", "2");

                const response = await fetch(url.toString(), {
                    headers: {
                        apikey: serviceKey,
                        Authorization: "Bearer " + serviceKey
                    }
                });

                if (!response.ok) {
                    throw new Error(
                        "Unable to check the member account"
                    );
                }

                return response.json();
            };

            let members = await findMember();

            if (members.length === 0) {

                const createResponse = await fetch(
                    new URL(
                        "/rest/v1/member_calculations",
                        supabaseUrl
                    ).toString(),
                    {
                        method: "POST",
                        headers: {
                            apikey: serviceKey,
                            Authorization: "Bearer " + serviceKey,
                            "Content-Type": "application/json",
                            Prefer: "return=representation"
                        },
                        body: JSON.stringify({
                            email: email
                        })
                    }
                );

                if (createResponse.ok) {
                    members = await createResponse.json();
                } else if (createResponse.status === 409) {
                    members = await findMember();
                } else {
                    console.error(
                        "Initial member record creation failed:",
                        createResponse.status,
                        await createResponse.text()
                    );

                    return res.status(500).json({
                        error: "Unable to create your Dietologics member account"
                    });
                }
            }

            if (
                !Array.isArray(members) ||
                members.length !== 1 ||
                !members[0].id
            ) {
                return res.status(409).json({
                    error: "A unique Dietologics member account could not be established."
                });
            }

            memberCalculationId = members[0].id;

            const linkUrl = new URL(
                "/rest/v1/bio_auth_enrollments",
                supabaseUrl
            );

            linkUrl.searchParams.set(
                "id",
                "eq." + enrollment.id
            );

            const linkResponse = await fetch(
                linkUrl.toString(),
                {
                    method: "PATCH",
                    headers: {
                        apikey: serviceKey,
                        Authorization: "Bearer " + serviceKey,
                        "Content-Type": "application/json",
                        Prefer: "return=representation"
                    },
                    body: JSON.stringify({
                        member_calculation_id: memberCalculationId
                    })
                }
            );

            if (!linkResponse.ok) {
                console.error(
                    "Enrollment association failed:",
                    linkResponse.status,
                    await linkResponse.text()
                );

                return res.status(500).json({
                    error: "Unable to associate your member account with Bio Authentication"
                });
            }

            const linkedEnrollment = await linkResponse.json();

            if (
                !Array.isArray(linkedEnrollment) ||
                linkedEnrollment.length !== 1 ||
                String(linkedEnrollment[0].member_calculation_id) !==
                    String(memberCalculationId)
            ) {
                return res.status(500).json({
                    error: "Unable to confirm your member account association"
                });
            }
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
                    member_calculation_id: memberCalculationId,
                    expires_at: expiresAt
                })
            }
        );

        if (!handoffResponse.ok) {
            console.error(
                "Bio Auth passkey handoff storage failed:",
                handoffResponse.status,
                await handoffResponse.text()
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
