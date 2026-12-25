
const crypto = require('node:crypto');

const BUCKET = 'posture-recordings';
const MAX_RECORDING_BYTES = 100 * 1024 * 1024;

function getSessionEmail(req) {
    const cookie = (req.headers.cookie || '')
        .split(';')
        .map(value => value.trim())
        .find(value => value.startsWith('mirror_me_session='));

    if (!cookie || !process.env.M_SESSION_SECRET) return null;

    const parts = cookie.substring('mirror_me_session='.length).split('.');
    if (parts.length !== 2) return null;

    const [payloadString, signature] = parts;
    const expected = crypto
        .createHmac('sha256', process.env.M_SESSION_SECRET)
        .update(payloadString)
        .digest('base64url');

    const a = Buffer.from(signature);
    const b = Buffer.from(expected);

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

    try {
        const payload = JSON.parse(
            Buffer.from(payloadString, 'base64url').toString('utf8')
        );

        if (!payload.email || !payload.exp || Date.now() > Number(payload.exp)) {
            return null;
        }

        return String(payload.email).trim().toLowerCase();
    } catch {
        return null;
    }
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
            return res.status(500).json({ error: 'Server configuration error' });
        }

        const baseUrl = SUPABASE_URL.replace(/\/+$/, '');
        const headers = {
            apikey: SUPABASESERVICEROLEKEY,
            Authorization: 'Bearer ' + SUPABASESERVICEROLEKEY,
            'Content-Type': 'application/json'
        };

        const body = req.body || {};
        const action = body.action;

        if (!['create_upload', 'attach', 'playback'].includes(action)) {
            return res.status(400).json({ error: 'Invalid video action' });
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
            return res.status(404).json({ error: 'Member account not found' });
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
        const sessionId = Number(body.session_id);

        if (!Number.isSafeInteger(sessionId) || sessionId <= 0) {
            return res.status(400).json({ error: 'A valid session ID is required' });
        }

        async function hasConsent(featureKey) {
            const response = await fetch(
                baseUrl +
                '/rest/v1/member_consents?select=action&member_id=eq.' +
                encodeURIComponent(memberId) +
                '&feature_key=eq.' + encodeURIComponent(featureKey) +
                '&order=created_at.desc&limit=1',
                { headers }
            );

            if (!response.ok) return false;

            const rows = await response.json();
            return Array.isArray(rows) &&
                rows.length === 1 &&
                rows[0].action === 'granted';
        }

                if (action !== 'playback') {
            const consentKeys = [
                'posture_camera',
                'posture_data_storage',
                'posture_video_recording'
            ];

            for (const key of consentKeys) {
                if (!(await hasConsent(key))) {
                    return res.status(403).json({
                        error: 'Active camera, posture-storage and video-recording consent are required.'
                    });
                }
            }
        }

        const sessionResponse = await fetch(
            baseUrl +
            '/rest/v1/posture_sessions?select=id,session_end,video_url&' +
            'id=eq.' + encodeURIComponent(sessionId) +
            '&user_id=eq.' + encodeURIComponent(email) +
            '&limit=1',
            { headers }
        );

        if (!sessionResponse.ok) {
            return res.status(500).json({
                error: 'Unable to verify your posture session'
            });
        }

        const sessions = await sessionResponse.json();

        if (!Array.isArray(sessions) || sessions.length !== 1) {
            return res.status(404).json({ error: 'Posture session not found' });
        }

        const session = sessions[0];

        if (action === 'create_upload') {
            if (session.session_end) {
                return res.status(409).json({
                    error: 'The posture session is already closed.'
                });
            }

            const contentType = String(body.content_type || '');

           if (!contentType.toLowerCase().startsWith('video/webm')) {
                return res.status(400).json({
                    error: 'Unsupported recording format'
                });
            }

            const fileName = crypto.randomUUID() + '.webm';
            const objectPath = memberId + '/' + sessionId + '/' + fileName;
            const encodedPath = objectPath
                .split('/')
                .map(encodeURIComponent)
                .join('/');

            const signedResponse = await fetch(
                baseUrl + '/storage/v1/object/upload/sign/' +
                BUCKET + '/' + encodedPath,
                {
                    method: 'POST',
                    headers: {
                        ...headers,
                        'x-upsert': 'false'
                    }
                }
            );

            const signedResult = await signedResponse.json();

            if (!signedResponse.ok || !signedResult.token) {
                console.error('Signed upload creation error:', signedResult);
                return res.status(502).json({
                    error: 'Unable to prepare secure video upload'
                });
            }

            return res.status(200).json({
                success: true,
                bucket: BUCKET,
                path: objectPath,
                token: signedResult.token,
                upload_url: baseUrl + '/storage/v1/object/upload/sign/' +
                    BUCKET + '/' + encodedPath +
                    '?token=' + encodeURIComponent(signedResult.token),
                max_bytes: MAX_RECORDING_BYTES
            });
        }

        const objectPath = String(body.path || '');

        if (
            !objectPath ||
            !objectPath.startsWith(memberId + '/' + sessionId + '/') ||
            objectPath.includes('..') ||
            objectPath.length > 500
        ) {
            return res.status(400).json({
                error: 'Invalid recording path for this member session'
            });
        }

        if (action === 'attach') {
            if (session.session_end) {
                return res.status(409).json({
                    error: 'The posture session is already closed.'
                });
            }

            const response = await fetch(
                baseUrl +
                '/rest/v1/posture_sessions?id=eq.' +
                encodeURIComponent(sessionId) +
                '&user_id=eq.' + encodeURIComponent(email),
                {
                    method: 'PATCH',
                    headers: {
                        ...headers,
                        Prefer: 'return=representation'
                    },
                    body: JSON.stringify({ video_url: objectPath })
                }
            );

            if (!response.ok) {
                console.error('Video attachment error:', await response.text());
                return res.status(500).json({
                    error: 'Unable to attach the recording to your session'
                });
            }

            const rows = await response.json();

            if (!Array.isArray(rows) || rows.length !== 1) {
                return res.status(404).json({
                    error: 'Posture session could not be updated'
                });
            }

            return res.status(200).json({
                success: true,
                video_saved: true
            });
        }

        if (!session.video_url || session.video_url !== objectPath) {
            return res.status(404).json({
                error: 'No recording is attached to this posture session'
            });
        }

        const encodedPath = objectPath
            .split('/')
            .map(encodeURIComponent)
            .join('/');

        const signedPlaybackResponse = await fetch(
            baseUrl + '/storage/v1/object/sign/' +
            BUCKET + '/' + encodedPath,
            {
                method: 'POST',
                headers,
                body: JSON.stringify({ expiresIn: 300 })
            }
        );

        const playbackResult = await signedPlaybackResponse.json();

        if (!signedPlaybackResponse.ok || !playbackResult.signedURL) {
            console.error('Playback URL error:', playbackResult);
            return res.status(502).json({
                error: 'Unable to prepare secure video playback'
            });
        }

        const playbackUrl = playbackResult.signedURL.startsWith('http')
            ? playbackResult.signedURL
            : baseUrl + '/storage/v1' + playbackResult.signedURL;

        return res.status(200).json({
            success: true,
            playback_url: playbackUrl,
            expires_in: 300
        });

    } catch (error) {
        console.error('Posture video API error:', error.message);
        return res.status(500).json({
            error: 'Unable to process the posture video request'
        });
    }
};
