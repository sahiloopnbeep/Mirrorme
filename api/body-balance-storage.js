const crypto = require('node:crypto');

const STORAGE_URL = process.env.BODY_BALANCE_STORAGE_URL;

function jsonResponse(res, status, data) {
    return res.status(status).json(data);
}

function getAuthenticatedEmail(req) {
    const cookieHeader = req.headers.cookie || '';

    const sessionCookie = cookieHeader
        .split(';')
        .map(item => item.trim())
        .find(item => item.startsWith('mirror_me_session='));

    if (!sessionCookie || !process.env.M_SESSION_SECRET) {
        return null;
    }

    const session = sessionCookie.substring(
        'mirror_me_session='.length
    );

    const parts = session.split('.');

    if (parts.length !== 2) {
        return null;
    }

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

async function getMemberId(email) {
    const supabaseUrl = process.env.SUPABASE_URL;
    const serviceRoleKey = process.env.SUPABASESERVICEROLEKEY;

    if (!supabaseUrl || !serviceRoleKey) {
        throw new Error('Supabase configuration is missing');
    }

    const url =
        supabaseUrl +
        '/rest/v1/members?select=id&email=eq.' +
        encodeURIComponent(email);

    const response = await fetch(url, {
        headers: {
            apikey: serviceRoleKey,
            Authorization: 'Bearer ' + serviceRoleKey
        }
    });

    if (!response.ok) {
        throw new Error('Unable to identify member');
    }

    const members = await response.json();

    if (!Array.isArray(members) || members.length !== 1) {
        throw new Error('Member profile could not be uniquely identified');
    }

    return members[0].id;
}

module.exports = async function handler(req, res) {
    if (req.method !== 'POST') {
        return jsonResponse(res, 405, {
            error: 'Method not allowed'
        });
    }

    try {
        const email = getAuthenticatedEmail(req);

        if (!email) {
            return jsonResponse(res, 401, {
                error: 'Not authenticated'
            });
        }

        if (!STORAGE_URL || !process.env.BODY_BALANCE_STORAGE_SECRET) {
            return jsonResponse(res, 500, {
                error: 'Storage service is not configured'
            });
        }

        const body = req.body || {};
        const action = body.action;

               if (!['save_document', 'append_chat', 'get_chat_history', 'save_intelligence'].includes(action)) {
            return jsonResponse(res, 400, {
                error: 'Invalid storage action'
            });
        }

        if (action === 'save_document') {
            if (
                typeof body.content !== 'string' ||
                !body.content.trim() ||
                body.content.length > 50000
            ) {
                return jsonResponse(res, 400, {
                    error: 'Invalid document content'
                });
            }
        }

        if (action === 'append_chat') {
            if (
                !['user', 'assistant'].includes(body.role) ||
                typeof body.message !== 'string' ||
                !body.message.trim() ||
                body.message.length > 10000
            ) {
                return jsonResponse(res, 400, {
                    error: 'Invalid chat entry'
                });
            }
        }
        if (action === 'save_intelligence') {
    if (
        (typeof body.content !== 'string' &&
         typeof body.continuity !== 'string') ||
        (typeof body.content === 'string' && body.content.length > 50000) ||
        (typeof body.continuity === 'string' && body.continuity.length > 50000) ||
        !(String(body.content || '').trim() ||
          String(body.continuity || '').trim())
    ) {
        return jsonResponse(res, 400, {
            error: 'Invalid intelligence content'
        });
    }
}

        const memberId = await getMemberId(email);

        const storageResponse = await fetch(STORAGE_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                secret: process.env.BODY_BALANCE_STORAGE_SECRET,
                action,
                memberId,
                               ...(action === 'save_document'
                    ? {
                        content: body.content,
                        title: body.title,
                        circle: body.circle
                    }
                    : action === 'append_chat'
                    ? {
                        role: body.role,
                        message: body.message
                    }
                    : action === 'get_chat_history'
                    ? {}
                    : {
                        circle: body.circle,
                        content: body.content || '',
                        continuity: body.continuity || ''
                    })
            }),
            signal: AbortSignal.timeout(30000)
        });

        const responseText = await storageResponse.text();

        let result;

        try {
            result = JSON.parse(responseText);
        } catch {
            throw new Error('Storage service returned an invalid response');
        }

        if (!storageResponse.ok || !result.ok) {
            return jsonResponse(
                res,
                result.limitReached ? 429 : 502,
                {
                    error: result.error || 'Storage request failed',
                    limitReached: Boolean(result.limitReached)
                }
            );
        }

        return jsonResponse(res, 200, result);

    } catch (error) {
        console.error('Body Balance storage error:', error.message);

        return jsonResponse(res, 500, {
            error: 'Unable to complete the storage request'
        });
    }
};
