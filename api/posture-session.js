
const crypto = require('node:crypto');

function getSessionEmail(req) {
    const cookieHeader = req.headers.cookie || '';

    const sessionCookie = cookieHeader
        .split(';')
        .map(item => item.trim())
        .find(item => item.startsWith('mirror_me_session='));

    if (!sessionCookie || !process.env.M_SESSION_SECRET) return null;

    const session = sessionCookie.substring('mirror_me_session='.length);
    const parts = session.split('.');

    if (parts.length !== 2) return null;

    const [payloadString, receivedSignature] = parts;

    const expectedSignature = crypto
        .createHmac('sha256', process.env.M_SESSION_SECRET)
        .update(payloadString)
        .digest('base64url');

    const receivedBuffer = Buffer.from(receivedSignature);
    const expectedBuffer = Buffer.from(expectedSignature);

    if (
        receivedBuffer.length !== expectedBuffer.length ||
        !crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
    ) {
        return null;
    }

    try {
        const payload = JSON.parse(
            Buffer.from(payloadString, 'base64url').toString('utf8')
        );

        if (
            !payload.email ||
            !payload.exp ||
            Date.now() > Number(payload.exp)
        ) {
            return null;
        }

        return String(payload.email).trim().toLowerCase();
    } catch {
        return null;
    }
}

function validNumber(value, min, max) {
    if (value === undefined || value === null || value === '') return null;

    const number = Number(value);

    if (!Number.isFinite(number) || number < min || number > max) {
        return undefined;
    }

    return number;
}

module.exports = async function handler(req, res) {
    res.setHeader('Cache-Control', 'no-store');

    if (req.method !== 'POST') {
        return res.status(405).json({ error: 'Method not allowed' });
    }

    try {
        const email = getSessionEmail(req);

        if (!email) {
            return res.status(401).json({
                error: 'Your portal session could not be verified.'
            });
        }

        const { SUPABASE_URL, SUPABASESERVICEROLEKEY } = process.env;

        if (!SUPABASE_URL || !SUPABASESERVICEROLEKEY) {
            return res.status(500).json({
                error: 'Server configuration error'
            });
        }

        const baseUrl = SUPABASE_URL.replace(/\/+$/, '');

        const headers = {
            apikey: SUPABASESERVICEROLEKEY,
            Authorization: 'Bearer ' + SUPABASESERVICEROLEKEY,
            'Content-Type': 'application/json'
        };

        const body = req.body || {};
        const { action } = body;

        if (!['start', 'log', 'end'].includes(action)) {
            return res.status(400).json({ error: 'Invalid action' });
        }

        const calculationResponse = await fetch(
            baseUrl +
            '/rest/v1/member_calculations?select=email&email=eq.' +
            encodeURIComponent(email) +
            '&limit=1',
            { headers }
        );

        if (!calculationResponse.ok) {
            return res.status(500).json({
                error: 'Unable to verify your member account'
            });
        }

        const calculations = await calculationResponse.json();

        if (!Array.isArray(calculations) || calculations.length !== 1) {
            return res.status(404).json({
                error: 'Member account not found'
            });
        }

        const memberResponse = await fetch(
            baseUrl + '/rest/v1/members?on_conflict=email',
            {
                method: 'POST',
                headers: {
                    ...headers,
                    Prefer: 'resolution=merge-duplicates,return=representation'
                },
                body: JSON.stringify({ email })
            }
        );

        if (!memberResponse.ok) {
            return res.status(500).json({
                error: 'Unable to establish your member record'
            });
        }

        const memberRows = await memberResponse.json();

        if (!Array.isArray(memberRows) || memberRows.length !== 1) {
            return res.status(500).json({
                error: 'Unable to confirm your member identity'
            });
        }

        const memberId = memberRows[0].id;

        async function hasActiveConsent(featureKey) {
            const response = await fetch(
                baseUrl +
                '/rest/v1/member_consents?select=action&member_id=eq.' +
                encodeURIComponent(memberId) +
                '&feature_key=eq.' +
                encodeURIComponent(featureKey) +
                '&order=created_at.desc&limit=1',
                { headers }
            );

            if (!response.ok) return false;

            const rows = await response.json();

            return Array.isArray(rows) &&
                rows.length === 1 &&
                rows[0].action === 'granted';
        }

        async function requirePostureConsent() {
            const cameraConsent = await hasActiveConsent('posture_camera');
            const storageConsent = await hasActiveConsent('posture_data_storage');

            return cameraConsent && storageConsent;
        }

        if (action === 'start') {
            if (!(await requirePostureConsent())) {
                return res.status(403).json({
                    error: 'Active camera and posture-storage consent are required.'
                });
            }

            const response = await fetch(
                baseUrl + '/rest/v1/posture_sessions',
                {
                    method: 'POST',
                    headers: {
                        ...headers,
                        Prefer: 'return=representation'
                    },
                    body: JSON.stringify({
                        user_id: email,
                        camera_on: true,
                        session_start: new Date().toISOString(),
                        was_cancelled: false
                    })
                }
            );

            if (!response.ok) {
                console.error('Posture session start error:', await response.text());

                return res.status(500).json({
                    error: 'Unable to start the posture session'
                });
            }

            const rows = await response.json();

            if (!Array.isArray(rows) || rows.length !== 1 || !rows[0].id) {
                return res.status(500).json({
                    error: 'Unable to confirm the posture session'
                });
            }

            return res.status(200).json({
                success: true,
                session_id: rows[0].id
            });
        }

        const sessionId = Number(body.session_id);

        if (
            !Number.isSafeInteger(sessionId) ||
            sessionId <= 0
        ) {
            return res.status(400).json({
                error: 'A valid session ID is required'
            });
        }

        const sessionUrl =
            baseUrl +
            '/rest/v1/posture_sessions?id=eq.' +
            encodeURIComponent(sessionId) +
            '&user_id=eq.' +
            encodeURIComponent(email);

        if (action === 'log') {
            if (!(await requirePostureConsent())) {
                return res.status(403).json({
                    error: 'Active camera and posture-storage consent are required.'
                });
            }

            const sessionCheck = await fetch(
                sessionUrl + '&select=id,session_end&limit=1',
                { headers }
            );

            if (!sessionCheck.ok) {
                return res.status(500).json({
                    error: 'Unable to verify the posture session'
                });
            }

            const sessions = await sessionCheck.json();

            if (
                !Array.isArray(sessions) ||
                sessions.length !== 1 ||
                sessions[0].session_end
            ) {
                return res.status(404).json({
                    error: 'Active posture session not found'
                });
            }

            const headAngle = validNumber(body.head_angle, -180, 180);
            const shoulderAngle = validNumber(body.shoulder_angle, -180, 180);
            const hipAngle = validNumber(body.hip_angle, -180, 180);
            const confidence = validNumber(body.angle_confidence, 0, 1);

            if (
                headAngle === undefined ||
                shoulderAngle === undefined ||
                hipAngle === undefined ||
                confidence === undefined
            ) {
                return res.status(400).json({
                    error: 'One or more posture measurements are invalid'
                });
            }

            const logRecord = {
                session_id: sessionId,
                head_angle: headAngle,
                shoulder_angle: shoulderAngle,
                hip_angle: hipAngle,
                angle_confidence: confidence,
                ai_feedback: String(body.ai_feedback || '').slice(0, 1000),
                needs_correction: String(body.needs_correction || '').slice(0, 500),
                rule_triggered: String(body.rule_triggered || '').slice(0, 200)
            };

            const response = await fetch(
                baseUrl + '/rest/v1/posture_logs',
                {
                    method: 'POST',
                    headers: {
                        ...headers,
                        Prefer: 'return=representation'
                    },
                    body: JSON.stringify(logRecord)
                }
            );

            if (!response.ok) {
                console.error('Posture log error:', await response.text());

                return res.status(500).json({
                    error: 'Unable to save posture measurements'
                });
            }

            return res.status(200).json({ success: true });
        }

        if (action === 'end') {
            const timerSeconds = validNumber(body.timer_seconds, 0, 86400);

            if (timerSeconds === undefined) {
                return res.status(400).json({
                    error: 'Invalid session duration'
                });
            }

            const response = await fetch(sessionUrl, {
                method: 'PATCH',
                headers: {
                    ...headers,
                    Prefer: 'return=representation'
                },
                body: JSON.stringify({
                    session_end: new Date().toISOString(),
                    camera_on: false,
                    timer_seconds: timerSeconds,
                    was_cancelled: body.was_cancelled === true,
                    session_notes: String(body.session_notes || '').slice(0, 1000)
                })
            });

            if (!response.ok) {
                console.error('Posture session end error:', await response.text());

                return res.status(500).json({
                    error: 'Unable to close the posture session'
                });
            }

            const rows = await response.json();

            if (!Array.isArray(rows) || rows.length !== 1) {
                return res.status(404).json({
                    error: 'Your posture session could not be found'
                });
            }

            return res.status(200).json({ success: true });
        }

    } catch (error) {
        console.error('Posture session API error:', error.message);

        return res.status(500).json({
            error: 'Unable to process the posture session'
        });
    }
};
