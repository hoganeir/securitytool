const SCHEMA_VERSION = "1.0";
const DOMAIN_ORDER = [
    "iam",
    "infrastructure",
    "application",
    "data-protection",
    "operational-readiness",
];
const VALID_SCORES = new Set(["RED", "YELLOW", "GREEN"]);
const VALID_DOMAIN_IDS = new Set(DOMAIN_ORDER);
const VALID_INTEGRATION_TYPES = new Set([
    "website",
    "repository",
    "cloud-config",
    "saas-identity",
]);
export function generateReport(input, domains, scores) {
    validateIntegrationResult(input);
    validateDomainResults(domains);
    validateScoreResult(scores, domains);
    const generatedAt = new Date().toISOString();
    const domainResults = mergeScoresIntoDomainResults(domains, scores);
    const summary = buildSummary(scores.overall, domainResults);
    return {
        schemaVersion: SCHEMA_VERSION,
        generatedAt,
        overallRating: scores.overall,
        summary,
        domainResults,
    };
}
function validateIntegrationResult(input) {
    if (!input || typeof input !== "object")
        throw new Error("generateReport: input must be a non-null object");
    if (!VALID_INTEGRATION_TYPES.has(input.integrationType))
        throw new Error(`generateReport: invalid input.integrationType "${input.integrationType}"`);
    if (typeof input.targetId !== "string")
        throw new Error("generateReport: input.targetId must be a string");
    if (typeof input.collectedAt !== "string")
        throw new Error("generateReport: input.collectedAt must be a string");
    if (!input.data || typeof input.data !== "object")
        throw new Error("generateReport: input.data must be a non-null object");
    const kind = input.data.kind;
    if (kind !== "website" && kind !== "repository" && kind !== "cloud-config" && kind !== "saas-identity")
        throw new Error(`generateReport: input.data.kind must be a valid payload kind, got "${String(kind)}"`);
    if (!("facts" in input.data) || typeof input.data.facts !== "object")
        throw new Error("generateReport: input.data.facts must be an object");
}
function validateDomainResults(domains) {
    if (!Array.isArray(domains))
        throw new Error("generateReport: domains must be an array");
    if (domains.length !== DOMAIN_ORDER.length)
        throw new Error(`generateReport: domains must have exactly ${DOMAIN_ORDER.length} entries, got ${domains.length}`);
    const seenIds = new Set();
    for (const d of domains) {
        if (!d || typeof d !== "object")
            throw new Error("generateReport: each domain must be a non-null object");
        if (!VALID_DOMAIN_IDS.has(d.domainId))
            throw new Error(`generateReport: invalid domainId "${d.domainId}"`);
        if (seenIds.has(d.domainId))
            throw new Error(`generateReport: duplicate domainId "${d.domainId}"`);
        seenIds.add(d.domainId);
        if (typeof d.domainName !== "string")
            throw new Error(`generateReport: domain "${d.domainId}" domainName must be a string`);
        if (!Array.isArray(d.findings))
            throw new Error(`generateReport: domain "${d.domainId}" findings must be an array`);
        if (!Array.isArray(d.remediationSummary))
            throw new Error(`generateReport: domain "${d.domainId}" remediationSummary must be an array`);
        for (const f of d.findings)
            validateFinding(f, d.domainId);
    }
    for (const id of DOMAIN_ORDER) {
        if (!seenIds.has(id))
            throw new Error(`generateReport: missing domain "${id}"`);
    }
}
function validateFinding(f, domainId) {
    if (!f || typeof f !== "object")
        throw new Error("generateReport: each finding must be a non-null object");
    if (typeof f.id !== "string")
        throw new Error(`generateReport: finding in domain "${domainId}" must have id string`);
    if (f.domainId !== domainId)
        throw new Error(`generateReport: finding "${f.id}" domainId "${f.domainId}" does not match domain "${domainId}"`);
    if (typeof f.title !== "string")
        throw new Error(`generateReport: finding "${f.id}" title must be a string`);
    if (typeof f.description !== "string")
        throw new Error(`generateReport: finding "${f.id}" description must be a string`);
    if (!Array.isArray(f.evidence))
        throw new Error(`generateReport: finding "${f.id}" evidence must be an array`);
    if (!Array.isArray(f.remediationSteps) || f.remediationSteps.length === 0)
        throw new Error(`generateReport: finding "${f.id}" remediationSteps must be a non-empty array`);
}
function validateScoreResult(scores, domains) {
    if (!scores || typeof scores !== "object")
        throw new Error("generateReport: scores must be a non-null object");
    if (!VALID_SCORES.has(scores.overall))
        throw new Error(`generateReport: scores.overall must be RED, YELLOW, or GREEN, got "${String(scores.overall)}"`);
    if (!scores.domains || typeof scores.domains !== "object")
        throw new Error("generateReport: scores.domains must be an object");
    for (const d of domains) {
        const s = scores.domains[d.domainId];
        if (s === undefined)
            throw new Error(`generateReport: scores.domains missing key "${d.domainId}"`);
        if (!VALID_SCORES.has(s))
            throw new Error(`generateReport: scores.domains["${d.domainId}"] must be RED, YELLOW, or GREEN, got "${String(s)}"`);
    }
}
function mergeScoresIntoDomainResults(domains, scores) {
    const byId = new Map();
    for (const d of domains)
        byId.set(d.domainId, d);
    return DOMAIN_ORDER.map((domainId) => {
        const d = byId.get(domainId);
        if (!d)
            throw new Error(`generateReport: missing domain "${domainId}"`);
        const score = scores.domains[domainId];
        if (score === undefined)
            throw new Error(`generateReport: missing score for domain "${domainId}"`);
        return { domainId: d.domainId, domainName: d.domainName, score, findings: d.findings, remediationSummary: d.remediationSummary };
    });
}
function buildSummary(overall, domainResults) {
    const totalFindings = domainResults.reduce((n, d) => n + d.findings.length, 0);
    if (overall === "RED")
        return `Critical issues found. ${totalFindings} finding(s) across ${domainResults.length} domains. Address RED findings first.`;
    if (overall === "YELLOW")
        return `Some improvements recommended. ${totalFindings} finding(s) across ${domainResults.length} domains. Review YELLOW areas.`;
    return totalFindings === 0
        ? "No findings. Security posture is GREEN across all domains."
        : `No critical or multiple medium findings. ${totalFindings} finding(s) reviewed. Maintain current practices.`;
}
