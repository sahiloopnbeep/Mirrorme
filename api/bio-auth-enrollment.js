
module.exports = async function handler(req, res) {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");

    if (req.method !== "POST") {
        return res.status(405).json({
            error: "Method not allowed"
        });
    }

    try {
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
    const authError = await authResponse.text();

    console.error(
        "Bio Auth verification failed:",
        authResponse.status,
        authError
    );

    return res.status(401).json({
        error: "Unable to verify email identity: " + authError
    });
}

        const authUser = await authResponse.json();

        if (
            !authUser.id ||
            !authUser.email ||
            !authUser.email_confirmed_at
        ) {
            return res.status(403).json({
                error: "Email verification is required"
            });
        }

        const email = authUser.email.trim().toLowerCase();
        const userId = authUser.id;

        const existingUrl = new URL(
            "/rest/v1/bio_auth_enrollments",
            supabaseUrl
        );

        existingUrl.searchParams.set(
            "select",
            "id,email,auth_user_id,status"
        );

        existingUrl.searchParams.set(
    "email",
    "eq." + email
);

        existingUrl.searchParams.set("limit", "1");

        const existingResponse = await fetch(
            existingUrl.toString(),
            {
                headers: {
                    apikey: serviceKey,
                    
                }
            }
        );

        
if (!existingResponse.ok) {
    const lookupError = await existingResponse.text();

    console.error(
        "Bio enrollment lookup failed:",
        existingResponse.status,
        lookupError
    );

    return res.status(500).json({
        error: "Unable to check onboarding record",
        details: lookupError
    });
}


        const existingRecords = await existingResponse.json();

        if (existingRecords.length > 0) {
    const existing = existingRecords[0];

    if (existing.auth_user_id !== userId) {
        return res.status(409).json({
            error: "An enrollment already exists for this email but is linked to a different authentication identity."
        });
    }

    if (existing.email.toLowerCase() !== email) {
                return res.status(409).json({
                    error: "The verified email does not match the existing onboarding record"
                });
            }

            if (existing.status === "started") {
                const updateUrl = new URL(
                    "/rest/v1/bio_auth_enrollments",
                    supabaseUrl
                );

                updateUrl.searchParams.set(
                    "id",
                    "eq." + existing.id
                );

                const updateResponse = await fetch(
                    updateUrl.toString(),
                    {
                        method: "PATCH",
                        headers: {
                            apikey: serviceKey,
                            
                            "Content-Type": "application/json",
                            Prefer: "return=minimal"
                        },
                        body: JSON.stringify({
                            status: "email_verified",
                            email_verified_at: authUser.email_confirmed_at
                        })
                    }
                );

                if (!updateResponse.ok) {
                    return res.status(500).json({
                        error: "Unable to update onboarding record"
                    });
                }

                return res.status(200).json({
                    success: true,
                    status: "email_verified"
                });
            }

            return res.status(200).json({
                success: true,
                status: existing.status
            });
        }

        const insertResponse = await fetch(
            new URL(
                "/rest/v1/bio_auth_enrollments",
                supabaseUrl
            ).toString(),
            {
                method: "POST",
                headers: {
                    apikey: serviceKey,
                
                    "Content-Type": "application/json",
                    Prefer: "return=minimal"
                },
                body: JSON.stringify({
                    auth_user_id: userId,
                    email: email,
                    email_verified_at: authUser.email_confirmed_at,
                    status: "email_verified"
                })
            }
        );

        if (!insertResponse.ok) {
            console.error(
                "Bio enrollment insert failed:",
                insertResponse.status,
                await insertResponse.text()
            );

            return res.status(409).json({
                error: "Unable to create onboarding record. This email may already be registered."
            });
        }

        return res.status(200).json({
            success: true,
            status: "email_verified"
        });

    } catch (error) {
        console.error(
            "Bio enrollment error:",
            error.message
        );

        return res.status(500).json({
            error: "Unable to complete email enrollment"
        });
    }
};
