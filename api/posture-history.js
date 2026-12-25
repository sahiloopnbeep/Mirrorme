
const crypto = require('node:crypto');

function getSessionEmail(req) {
    const cookie = (req.headers.cookie || '')
        .split(';')
        .map(item => item.trim())
        .find(item => item.startsWith('mirror_me_session='));

    if (!cookie || !process.env.M_SESSION_SECRET) return null;

    const parts = cookie.substring('mirror_me_session='.length).split('.');
    if (parts.length !== 2) return null;

    const [payloadString, receivedSignature] = parts;
    const expectedSignature = crypto
        .createHmac('sha256', process.env.M_SESSION_SECRET)
        .update(payloadString)
        .digest('base64url');

    const received = Buffer.from(receivedSignature);
    const expected = Buffer.from(expectedSignature);

    if (
        received.length !== expected.length ||
        !crypto.timingSafeEqual(received, expected)
    ) {
        return null;
    }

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

        const memberCheck = await fetch(
            baseUrl +
            '/rest/v1/member_calculations?select=email&email=eq.' +
            encodeURIComponent(email) +
            '&limit=1',
            { headers }
        );

        if (!memberCheck.ok) {
            return res.status(500).json({
                error: 'Unable to verify your member account'
            });
        }

        const members = await memberCheck.json();

        if (!Array.isArray(members) || members.length !== 1) {
            return res.status(404).json({
                error: 'Member account not found'
            });
        }

        const sessionResponse = await fetch(
            baseUrl +
            '/rest/v1/posture_sessions?select=*&user_id=eq.' +
            encodeURIComponent(email) +
            '&order=session_start.desc&limit=50',
            { headers }
        );

        if (!sessionResponse.ok) {
            console.error('Posture history session error:', await sessionResponse.text());
            return res.status(500).json({
                error: 'Unable to retrieve posture session history'
            });
        }

        const sessions = await sessionResponse.json();

        if (!Array.isArray(sessions) || sessions.length === 0) {
            return res.status(200).json({
                success: true,
                sessions: []
            });
        }

        const sessionIds = sessions
            .map(session => Number(session.id))
            .filter(id => Number.isSafeInteger(id) && id > 0);

        if (sessionIds.length === 0) {
            return res.status(200).json({
                success: true,
                sessions: []
            });
        }

        const logsResponse = await fetch(
            baseUrl +
            '/rest/v1/posture_logs?select=*&session_id=in.(' +
            sessionIds.join(',') +
            ')',
            { headers }
        );

        if (!logsResponse.ok) {
            console.error('Posture history measurements error:', await logsResponse.text());
            return res.status(500).json({
                error: 'Unable to retrieve posture measurements'
            });
        }

        const logs = await logsResponse.json();
        const logsBySession = {};

        for (const log of logs) {
            const key = String(log.session_id);

            if (!logsBySession[key]) {
                logsBySession[key] = [];
            }

            logsBySession[key].push(log);
        }

        const history = sessions.map(session => ({
            ...session,
            measurements: logsBySession[String(session.id)] || []
        }));

        return res.status(200).json({
            success: true,
            sessions: history
        });

    } catch (error) {
        console.error('Posture history API error:', error.message);

        return res.status(500).json({
            error: 'Unable to retrieve posture history'
        });
    }
};
