
const crypto = require('node:crypto');

const WORKER_URL =
    'https://caspian-dietologics.sahitya.workers.dev';

const USDA_URL =
    'https://api.nal.usda.gov/fdc/v1';

const NUTRIENTS = {
    energy: { number: '1008', unit: 'kcal' },
    protein: { number: '1003', unit: 'g' },
    fat: { number: '1004', unit: 'g' },
    carbohydrates: { number: '1005', unit: 'g' },
    fibre: { number: '1079', unit: 'g' },
    calcium: { number: '1087', unit: 'mg' },
    iron: { number: '1089', unit: 'mg' },
    magnesium: { number: '1090', unit: 'mg' },
    phosphorus: { number: '1091', unit: 'mg' },
    potassium: { number: '1092', unit: 'mg' },
    sodium: { number: '1093', unit: 'mg' },
    zinc: { number: '1095', unit: 'mg' },
    vitamin_c: { number: '1162', unit: 'mg' },
    vitamin_b12: { number: '1178', unit: 'µg' },
    vitamin_d: { number: '1114', unit: 'µg' },
    folate: { number: '1177', unit: 'µg' }
};

function jsonResponse(res, status, data) {
    return res.status(status).json(data);
}

async function supabaseRequest(url, serviceRoleKey, options = {}) {
    return fetch(url, {
        ...options,
        headers: {
            apikey: serviceRoleKey,
            Authorization: 'Bearer ' + serviceRoleKey,
            'Content-Type': 'application/json',
            ...(options.headers || {})
        }
    });
}

function emptyNutrients() {
    const result = {};

    for (const [name, definition] of Object.entries(NUTRIENTS)) {
        result[name] = {
            value: 0,
            unit: definition.unit
        };
    }

    return result;
}

function addNutrients(target, source) {
    for (const name of Object.keys(NUTRIENTS)) {
        const value = Number(source?.[name]?.value || 0);
        target[name].value += value;
    }
}

function roundNutrients(nutrients) {
    for (const item of Object.values(nutrients)) {
        item.value = Math.round(item.value * 100) / 100;
    }

    return nutrients;
}

function extractNutrients(food) {
    const result = emptyNutrients();

    const entries = Array.isArray(food.foodNutrients)
        ? food.foodNutrients
        : [];

    for (const [name, definition] of Object.entries(NUTRIENTS)) {
        const match = entries.find(item => {
            const nutrientId = item.nutrient?.id;

            if (nutrientId !== undefined) {
                return String(nutrientId) === definition.number;
            }

            const number =
                item.nutrient?.number ??
                item.nutrientNumber ??
                item.number;

            return String(number) === definition.number;
        });

        const amount = Number(
            match?.amount ??
            match?.value ??
            0
        );

        if (Number.isFinite(amount)) {
            result[name].value = amount;
        }
    }

    return result;
}
async function findFoodNutrition(foodName, quantityGrams, apiKey) {
    const searchResponse = await fetch(
        USDA_URL + '/foods/search?api_key=' + encodeURIComponent(apiKey),
        {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                query: foodName,
                pageSize: 10,
                dataType: [
                    'Foundation',
                    'SR Legacy'
                ]
            })
        }
    );

    if (!searchResponse.ok) {
        throw new Error('Food database search failed');
    }

    const searchResult = await searchResponse.json();
    const foods = Array.isArray(searchResult.foods)
        ? searchResult.foods
        : [];

    if (!foods.length) {
        return null;
    }

    const queryWords = foodName
        .toLowerCase()
        .replace(/[^a-z0-9\s]/g, ' ')
        .split(/\s+/)
        .filter(word => word.length > 2);

    const unsuitableTerms = [
        'breaded',
        'battered',
        'stuffed',
        'nuggets',
        'tenders',
        'sausage',
        'processed'
    ];

    const rankedFoods = foods
        .map(food => {
            const description = (food.description || '').toLowerCase();

            let score = 0;

            for (const word of queryWords) {
                if (description.includes(word)) {
                    score += 2;
                }
            }

            for (const term of unsuitableTerms) {
                if (
                    description.includes(term) &&
                    !foodName.toLowerCase().includes(term)
                ) {
                    score -= 5;
                }
            }

            if (
                description.includes('meat only') &&
                foodName.toLowerCase().includes('breast')
            ) {
                score += 2;
            }

            return { food, score };
        })
        .sort((a, b) => b.score - a.score);

    const bestMatch = rankedFoods[0];

    if (!bestMatch || bestMatch.score < 4) {
        return null;
    }

    const selectedFood = bestMatch.food;

    const detailResponse = await fetch(
        USDA_URL +
        '/food/' +
        encodeURIComponent(selectedFood.fdcId) +
        '?api_key=' +
        encodeURIComponent(apiKey)
    );

    if (!detailResponse.ok) {
        throw new Error('Food nutrient lookup failed');
    }

    const detail = await detailResponse.json();

    const nutrientsPer100g = extractNutrients(detail);

    const multiplier = quantityGrams / 100;
    const calculated = emptyNutrients();

    for (const name of Object.keys(NUTRIENTS)) {
        calculated[name].value =
            nutrientsPer100g[name].value * multiplier;
    }

    return {
        name: selectedFood.description || foodName,
        requested_name: foodName,
        fdc_id: selectedFood.fdcId,
        quantity_g: quantityGrams,
        preparation: null,
        nutrients: roundNutrients(calculated)
    };
}

function validQuantity(value) {
    const grams = Number(value);

    return Number.isFinite(grams) &&
        grams > 0 &&
        grams <= 10000;
}

async function getDailyLogs(
    supabaseUrl,
    serviceRoleKey,
    memberId,
    logDate
) {
    const url =
        supabaseUrl +
        '/rest/v1/nutrition_food_logs?select=id,log_date,consumed_at,meal_type,food_items,nutrient_totals,original_description' +
        '&member_id=eq.' + encodeURIComponent(memberId) +
        '&log_date=eq.' + encodeURIComponent(logDate) +
        '&order=consumed_at.asc';

    const response = await supabaseRequest(
        url,
        serviceRoleKey
    );

    if (!response.ok) {
        throw new Error('Unable to retrieve nutrition history');
    }

    return response.json();
}

async function handleDailyAnalysis(
    supabaseUrl,
    serviceRoleKey,
    memberId,
    logDate,
    intent
) {
    const logs = await getDailyLogs(
        supabaseUrl,
        serviceRoleKey,
        memberId,
        logDate
    );

    if (!logs.length) {
        return {
            reply: 'There are no food entries saved for today yet. Tell me what you have eaten, including approximate quantities, and I can begin calculating your intake.',
            nutrition: {
                intent,
                entries: [],
                totals: emptyNutrients()
            }
        };
    }

    const totals = emptyNutrients();

    for (const log of logs) {
        addNutrients(totals, log.nutrient_totals);
    }

    const rounded = roundNutrients(totals);

    return {
        reply: 'Here is your recorded nutrition intake for today. These totals include the food entries currently saved in your food log.',
        nutrition: {
            intent,
            date: logDate,
            entries: logs,
            totals: rounded
        }
    };
}

module.exports = async function handler(req, res) {
    if (req.method !== 'POST') {
        return jsonResponse(res, 405, {
            error: 'Method not allowed'
        });
    }

    try {
        const cookieHeader = req.headers.cookie || '';

        const sessionCookie = cookieHeader
            .split(';')
            .map(item => item.trim())
            .find(item =>
                item.startsWith('mirror_me_session=')
            );

        if (!sessionCookie) {
            return jsonResponse(res, 401, {
                error: 'Not authenticated'
            });
        }

        const session = sessionCookie.substring(
            'mirror_me_session='.length
        );

        const parts = session.split('.');

        if (parts.length !== 2) {
            return jsonResponse(res, 401, {
                error: 'Invalid session'
            });
        }

        const [payloadString, receivedSignature] = parts;

        if (!process.env.M_SESSION_SECRET) {
            return jsonResponse(res, 500, {
                error: 'Server configuration error'
            });
        }

        const expectedSignature = crypto
            .createHmac(
                'sha256',
                process.env.M_SESSION_SECRET
            )
            .update(payloadString)
            .digest('base64url');

        const receivedBuffer = Buffer.from(receivedSignature);
        const expectedBuffer = Buffer.from(expectedSignature);

        if (
            receivedBuffer.length !== expectedBuffer.length ||
            !crypto.timingSafeEqual(
                receivedBuffer,
                expectedBuffer
            )
        ) {
            return jsonResponse(res, 401, {
                error: 'Invalid session'
            });
        }

        let payload;

        try {
            payload = JSON.parse(
                Buffer.from(
                    payloadString,
                    'base64url'
                ).toString('utf8')
            );
        } catch {
            return jsonResponse(res, 401, {
                error: 'Invalid session data'
            });
        }

        if (
            !payload.email ||
            !payload.exp ||
            Date.now() > Number(payload.exp)
        ) {
            return jsonResponse(res, 401, {
                error: 'Session expired or invalid'
            });
        }

        const email = String(payload.email)
            .trim()
            .toLowerCase();

        const supabaseUrl =
            process.env.SUPABASE_URL;

        const serviceRoleKey =
            process.env.SUPABASESERVICEROLEKEY;

        if (!supabaseUrl || !serviceRoleKey) {
            return jsonResponse(res, 500, {
                error: 'Server configuration error'
            });
        }

        
        const calculationUrl =
            supabaseUrl +
            '/rest/v1/member_calculations?select=id,name,age,sex,bmi,whr,gut_health_score,gut_health_insights,gut_clinical_insights,gut_action,allergy_severity,stress_score,stress_interpretation,stress_clinical,stress_action,musculoskeletal_score,musculoskeletal_interpretation,muscle_clinical,muscle_action,metabolic_score,metabolic_interpretation,metabolic_clinical,metabolic_action,metabolic_age,biological_age,age_difference,age_interpretation,nutritional_recommendations,deficiency_micros,synergy,food_sources&email=eq.' +
            encodeURIComponent(email);

        const calculationResponse = await supabaseRequest(
            calculationUrl,
            serviceRoleKey
        );

        if (!calculationResponse.ok) {
            return jsonResponse(res, 500, {
                error: 'Unable to retrieve member baseline'
            });
        }

        const calculations = await calculationResponse.json();

        if (!Array.isArray(calculations) || calculations.length !== 1) {
            return jsonResponse(res, 401, {
                error: 'Member assessment could not be uniquely identified'
            });
        }

        const memberUrl =
            supabaseUrl +
            '/rest/v1/members?select=id,email,full_name,location&email=eq.' +
            encodeURIComponent(email);

        const memberResponse = await supabaseRequest(
            memberUrl,
            serviceRoleKey
        );

        if (!memberResponse.ok) {
            return jsonResponse(res, 500, {
                error: 'Unable to identify member profile'
            });
        }

        const memberRecords = await memberResponse.json();

        if (!Array.isArray(memberRecords) || memberRecords.length !== 1) {
            return jsonResponse(res, 401, {
                error: 'Member profile could not be uniquely identified'
            });
        }

        const memberId = memberRecords[0].id;
        const baseline = calculations[0];

        const memberContext = {
            profile: {
                name: memberRecords[0].full_name || baseline.name || null,
                location: memberRecords[0].location || null,
                age: baseline.age,
                sex: baseline.sex
            },
            baseline: {
                bmi: baseline.bmi,
                whr: baseline.whr,
                gut_health_score: baseline.gut_health_score,
                gut_health_insights: baseline.gut_health_insights,
                gut_clinical_insights: baseline.gut_clinical_insights,
                gut_action: baseline.gut_action,
                allergy_severity: baseline.allergy_severity,
                stress_score: baseline.stress_score,
                stress_interpretation: baseline.stress_interpretation,
                stress_clinical: baseline.stress_clinical,
                stress_action: baseline.stress_action,
                musculoskeletal_score: baseline.musculoskeletal_score,
                musculoskeletal_interpretation: baseline.musculoskeletal_interpretation,
                muscle_clinical: baseline.muscle_clinical,
                muscle_action: baseline.muscle_action,
                metabolic_score: baseline.metabolic_score,
                metabolic_interpretation: baseline.metabolic_interpretation,
                metabolic_clinical: baseline.metabolic_clinical,
                metabolic_action: baseline.metabolic_action,
                metabolic_age: baseline.metabolic_age,
                biological_age: baseline.biological_age,
                age_difference: baseline.age_difference,
                age_interpretation: baseline.age_interpretation,
                nutritional_recommendations: baseline.nutritional_recommendations,
                deficiency_micros: baseline.deficiency_micros,
                synergy: baseline.synergy,
                food_sources: baseline.food_sources
            }
        };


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

        const requestedLanguage =
            req.body && req.body.language;

        const language = supportedLanguages.includes(
            requestedLanguage
        )
            ? requestedLanguage
            : 'en-US';

        if (
            typeof message !== 'string' ||
            !message.trim() ||
            message.length > 2000
        ) {
            return jsonResponse(res, 400, {
                error: 'Please enter a valid message'
            });
        }

        if (!process.env.CASPIAN_API_SECRET) {
            return jsonResponse(res, 500, {
                error: 'Server configuration error'
            });
        }

        const workerResponse = await fetch(
            WORKER_URL,
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization':
                        'Bearer ' +
                        process.env.CASPIAN_API_SECRET
                },
                body: JSON.stringify({
    message: message.trim(),
    language,
    memberContext
}),
                signal: AbortSignal.timeout(30000)
            }
        );

        const workerText = await workerResponse.text();

let result;

try {
    result = JSON.parse(workerText);
} catch {
    result = { error: workerText };
}

if (!workerResponse.ok) {
    console.error(
        'Caspian Worker error:',
        workerResponse.status,
        workerText
    );

    return jsonResponse(res, 502, {
        error: 'Caspian Worker request failed',
        worker_status: workerResponse.status,
        worker_error: result.error || workerText
    });
}

        if (
            !result ||
            typeof result.reply !== 'string' ||
            !result.reply.trim()
        ) {
            return jsonResponse(res, 502, {
                error: 'Caspian returned an invalid response'
            });
        }

        const nutrition = result.nutrition || {};
        const intent = nutrition.intent || 'none';

        const logDate = new Date()
            .toISOString()
            .slice(0, 10);

        if (
            intent === 'daily_analysis' ||
            intent === 'chrono_nutrition'
        ) {
            const dailyResult = await handleDailyAnalysis(
                supabaseUrl,
                serviceRoleKey,
                memberId,
                logDate,
                intent
            );

            return jsonResponse(res, 200, dailyResult);
        }

        if (
            intent === 'food_log' ||
            intent === 'nutrient_calculation'
        ) {
            const foods = Array.isArray(nutrition.foods)
                ? nutrition.foods
                : [];

            if (!foods.length) {
                        return jsonResponse(res, 200, {
            reply: result.reply.trim(),
            nutrition,
            movement: result.movement || {
                summary: "",
                observations: [],
                recommendations: []
            },
            mind: result.mind || {
                summary: "",
                observations: [],
                recommendations: []
            }
        });
            }

            const missingQuantity = foods.some(food =>
                !validQuantity(food.quantity_g)
            );

            if (missingQuantity) {
                return jsonResponse(res, 200, {
                    reply: result.reply.trim(),
                    nutrition
                });
            }

            const apiKey = process.env.DL_FOODDATA_TOKEN;

            if (!apiKey) {
                return jsonResponse(res, 503, {
                    error: 'Nutrition food database is not configured'
                });
            }

            const calculatedFoods = [];

            for (const food of foods) {
                const calculated = await findFoodNutrition(
                    String(food.name || '').trim(),
                    Number(food.quantity_g),
                    apiKey
                );

                if (!calculated) {
                    return jsonResponse(res, 200, {
                        reply:
                            'I could not confidently match "' +
                            String(food.name || 'this food') +
                            '" in the food database. Please give me a more specific food name or its ingredients.',
                        nutrition: {
                            intent,
                            foods: [],
                            needs_clarification: true
                        }
                    });
                }

                calculatedFoods.push(calculated);
            }

            const totals = emptyNutrients();

            for (const food of calculatedFoods) {
                addNutrients(totals, food.nutrients);
            }

            roundNutrients(totals);

            let savedLog = null;

            if (intent === 'food_log') {
                const now = new Date().toISOString();

                const insertUrl =
                    supabaseUrl +
                    '/rest/v1/nutrition_food_logs';

                const insertResponse = await supabaseRequest(
                    insertUrl,
                    serviceRoleKey,
                    {
                        method: 'POST',
                        headers: {
                            Prefer: 'return=representation'
                        },
                        body: JSON.stringify({
                            member_id: memberId,
                            log_date: logDate,
                            consumed_at: now,
                            meal_type: nutrition.meal_type || null,
                            food_items: calculatedFoods,
                            nutrient_totals: totals,
                            original_description: message.trim(),
                            calculation_source: 'USDA FoodData Central',
                            estimation_confidence: 'database_match'
                        })
                    }
                );

                if (!insertResponse.ok) {
    const databaseError = await insertResponse.text();

    console.error(
        'Nutrition food log database error:',
        insertResponse.status,
        databaseError
    );

    return jsonResponse(res, 500, {
        error: 'Unable to save food entry',
        database_status: insertResponse.status,
        database_error: databaseError
    });
}
                const inserted = await insertResponse.json();
                savedLog = inserted[0] || null;
            }

            return jsonResponse(res, 200, {
                reply: result.reply.trim(),
                nutrition: {
                    intent,
                    date: logDate,
                    foods: calculatedFoods,
                    totals,
                    saved: Boolean(savedLog),
                    log: savedLog
                }
            });
        }

        return jsonResponse(res, 200, {
            reply: result.reply.trim(),
            nutrition
        });

    } catch (error) {
        console.error(
            'Caspian API error:',
            error.message
        );

        return jsonResponse(res, 500, {
            error: 'Unable to process your message'
        });
    }
};
