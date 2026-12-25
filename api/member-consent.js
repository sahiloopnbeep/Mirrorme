
const crypto = require('node:crypto');

const CONSENT_VERSION = '1.0';

const CONSENT_TEXT = {
    caspian_voice:
        'I agree to use microphone access for voice interaction with Caspian. Speech recognition may be handled by my browser or device and is subject to the relevant provider privacy terms. I can use text chat instead.',

    posture_camera:
        'I agree to enable camera access for live posture analysis. Camera frames are processed in the browser for pose estimation. Raw camera video is not uploaded or stored by the Dietologics Portal.',

    posture_data_storage:
        'I agree to save derived posture measurements and session details to my Dietologics member record for progress review. I understand that withdrawing future storage consent does not automatically delete previously stored records.'
};

function getSessionEmail(req) {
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

    let payload;

    try {
        payload = JSON.parse(
            Buffer.from(payloadString, 'base64url').toString('utf8')
        );
    } catch {
        return null;
    }

    if (
        !payload.email ||
        !payload.exp ||
        Date.now() > Number(payload.exp)
    ) {
        return null;
    }

    return String(payload.email).trim().toLowerCase();
}

module.exports = async function handler(req, res) {
    res.setHeader('Cache-Control', 'no-store');

    if (req.method !== 'POST') {
        return res.status(405).json({
            error: 'Method not allowed'
        });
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

        const { feature_key, action } = req.body || {};

        if (
            !Object.prototype.hasOwnProperty.call(
                CONSENT_TEXT,
                feature_key
            ) ||
            !['granted', 'withdrawn'].includes(action)
        ) {
            return res.status(400).json({
                error: 'Invalid consent request'
            });
        }

        const headers = {
            apikey: SUPABASESERVICEROLEKEY,
            Authorization: 'Bearer ' + SUPABASESERVICEROLEKEY,
            'Content-Type': 'application/json'
        };

        const baseUrl = SUPABASE_URL.replace(/\/+$/, '');

        const calculationUrl =
            baseUrl +
            '/rest/v1/member_calculations?select=id,name,email&email=eq.' +
            encodeURIComponent(email) +
            '&limit=1';

        const calculationResponse = await fetch(calculationUrl, {
            method: 'GET',
            headers
        });

        if (!calculationResponse.ok) {
            return res.status(500).json({
                error: 'Unable to verify your member record'
            });
        }

        const calculations = await calculationResponse.json();

        if (!Array.isArray(calculations) || calculations.length !== 1) {
            return res.status(404).json({
                error: 'Member account not found'
            });
        }

        const calculation = calculations[0];

        const memberRecord = {
            email: email
        };

        if (
            typeof calculation.name === 'string' &&
            calculation.name.trim()
        ) {
            memberRecord.full_name = calculation.name.trim();
        }

        const memberResponse = await fetch(
            baseUrl + '/rest/v1/members?on_conflict=email',
            {
                method: 'POST',
                headers: {
                    ...headers,
                    Prefer: 'resolution=merge-duplicates,return=representation'
                },
                body: JSON.stringify(memberRecord)
            }
        );

        if (!memberResponse.ok) {
            console.error(
                'Member mapping error:',
                memberResponse.status,
                await memberResponse.text()
            );

            return res.status(500).json({
                error: 'Unable to establish your member record'
            });
        }

        const memberRows = await memberResponse.json();

        if (
            !Array.isArray(memberRows) ||
            memberRows.length !== 1 ||
            !memberRows[0].id
        ) {
            return res.status(500).json({
                error: 'Unable to confirm your member identity'
            });
        }

        const memberId = memberRows[0].id;

        const consentResponse = await fetch(
            baseUrl + '/rest/v1/member_consents',
            {
                method: 'POST',
                headers: {
                    ...headers,
                    Prefer: 'return=representation'
                },
                body: JSON.stringify({
                    member_id: memberId,
                    feature_key,
                    action,
                    consent_version: CONSENT_VERSION,
                    consent_text: CONSENT_TEXT[feature_key],
                    user_agent: String(req.headers['user-agent'] || '')
                        .slice(0, 500)
                })
            }
        );

        if (!consentResponse.ok) {
            console.error(
                'Consent record error:',
                consentResponse.status,
                await consentResponse.text()
            );

            return res.status(500).json({
                error: 'Unable to save your consent record'
            });
        }

        const consentRows = await consentResponse.json();

        if (!Array.isArray(consentRows) || consentRows.length !== 1) {
            return res.status(500).json({
                error: 'Unable to confirm your consent record'
            });
        }

        return res.status(200).json({
            success: true,
            member_id: memberId,
            feature_key,
            action,
            consent_version: CONSENT_VERSION,
            consent_recorded: true
        });

    } catch (error) {
        console.error('Member consent API error:', error.message);

        return res.status(500).json({
            error: 'Unable to process your consent request'
        });
    }
};
