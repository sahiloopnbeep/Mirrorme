
const crypto = require('node:crypto');

module.exports = async function handler(req, res) {
    if (req.method !== 'POST') {
        return res.status(405).json({
            error: 'Method not allowed'
        });
    }

    try {
        const cookieHeader = req.headers.cookie || '';

        const sessionCookie = cookieHeader
            .split(';')
            .map(item => item.trim())
            .find(item => item.startsWith('mirror_me_session='));

        if (!sessionCookie) {
            return res.status(401).json({
                error: 'Not authenticated'
            });
        }

        const session = sessionCookie.substring(
            'mirror_me_session='.length
        );

        const parts = session.split('.');

        if (parts.length !== 2) {
            return res.status(401).json({
                error: 'Invalid session'
            });
        }

        const [payloadString, receivedSignature] = parts;

        if (!process.env.M_SESSION_SECRET) {
            return res.status(500).json({
                error: 'Server configuration error'
            });
        }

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
            return res.status(401).json({
                error: 'Invalid session'
            });
        }

        let payload;

        try {
            payload = JSON.parse(
                Buffer.from(payloadString, 'base64url').toString('utf8')
            );
        } catch {
            return res.status(401).json({
                error: 'Invalid session data'
            });
        }

        if (
            !payload.email ||
            !payload.exp ||
            Date.now() > Number(payload.exp)
        ) {
            return res.status(401).json({
                error: 'Session expired or invalid'
            });
        }

        const email = String(payload.email)
            .trim()
            .toLowerCase();

        if (!email) {
            return res.status(401).json({
                error: 'Invalid session email'
            });
        }

        const supabaseUrl = process.env.SUPABASE_URL;
        const serviceRoleKey = process.env.SUPABASESERVICEROLEKEY;

        if (!supabaseUrl || !serviceRoleKey) {
            return res.status(500).json({
                error: 'Server configuration error'
            });
        }

        const memberUrl =
            supabaseUrl +
            '/rest/v1/member_calculations?select=id&email=eq.' +
            encodeURIComponent(email) +
            '&limit=1';

        const memberResponse = await fetch(memberUrl, {
            method: 'GET',
            headers: {
                apikey: serviceRoleKey,
                Authorization: 'Bearer ' + serviceRoleKey
            }
        });

        if (!memberResponse.ok) {
            return res.status(500).json({
                error: 'Unable to verify member'
            });
        }

        const members = await memberResponse.json();

        if (!Array.isArray(members) || members.length === 0) {
            return res.status(401).json({
                error: 'Member account not found'
            });
        }

               const message = req.body && req.body.message;
        const supportedLanguages = [
            'en-US',
            'hi-IN',
            'te-IN',
            'ta-IN',
            'kn-IN',
            'ml-IN',
            'ar-SA',
            'sa-IN'
        ];

        const requestedLanguage = req.body && req.body.language;
        const language = supportedLanguages.includes(requestedLanguage)
            ? requestedLanguage
            : 'en-US';

        if (
            typeof message !== 'string' ||
            !message.trim() ||
            message.length > 2000
        ) {
            return res.status(400).json({
                error: 'Please enter a valid message'
            });
        }

        if (!process.env.CASPIAN_API_SECRET) {
            return res.status(500).json({
                error: 'Server configuration error'
            });
        }

        const workerResponse = await fetch(
            'https://caspian-dietologics.sahitya.workers.dev',
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization':
                        'Bearer ' + process.env.CASPIAN_API_SECRET
                },
                                body: JSON.stringify({
                    message: message.trim(),
                    language
                }),
                signal: AbortSignal.timeout(30000)
            }
        );

        const result = await workerResponse.json();

        if (!workerResponse.ok) {
            return res.status(502).json({
                error: 'Unable to reach Caspian'
            });
        }

        if (
            !result ||
            typeof result.reply !== 'string' ||
            !result.reply.trim()
        ) {
            return res.status(502).json({
                error: 'Caspian returned an invalid response'
            });
        }

        return res.status(200).json({
            reply: result.reply.trim()
        });

    } catch (error) {
        console.error('Caspian API error:', error.message);

        return res.status(500).json({
            error: 'Unable to process your message'
        });
    }
};
