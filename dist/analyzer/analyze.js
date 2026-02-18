const DOMAIN_ORDER = [
    "iam",
    "infrastructure",
    "application",
    "data-protection",
    "operational-readiness",
];
const DOMAIN_NAMES = {
    iam: "Identity & Access Management",
    infrastructure: "Infrastructure & Cloud Configuration",
    application: "Application & Code Security",
    "data-protection": "Data Protection & Encryption",
    "operational-readiness": "Operational Readiness",
};
const UNRATED = "UNRATED";
export function analyze(input) {
    const findings = runRules(input);
    const byDomain = groupFindingsByDomain(findings);
    return DOMAIN_ORDER.map((domainId) => toDomainResult(domainId, byDomain[domainId] ?? []));
}
function groupFindingsByDomain(findings) {
    const out = {
        iam: [],
        infrastructure: [],
        application: [],
        "data-protection": [],
        "operational-readiness": [],
    };
    for (const f of findings)
        out[f.domainId].push(f);
    return out;
}
function toDomainResult(domainId, findings) {
    return {
        domainId,
        domainName: DOMAIN_NAMES[domainId],
        score: UNRATED,
        findings,
        remediationSummary: [],
    };
}
function runRules(input) {
    const evidence = evidenceFromInput(input);
    const findings = [];
    switch (input.data.kind) {
        case "website":
            findings.push(...websiteRules(input, evidence));
            break;
        case "repository":
            findings.push(...repositoryRules(input, evidence));
            break;
        case "cloud-config":
            findings.push(...cloudConfigRules(input, evidence));
            break;
        case "saas-identity":
            findings.push(...saasIdentityRules(input, evidence));
            break;
    }
    return findings;
}
function evidenceFromInput(input) {
    const lines = [
        `integrationType: ${input.integrationType}`,
        `targetId: ${input.targetId}`,
        `collectedAt: ${input.collectedAt}`,
    ];
    const facts = input.data.facts;
    const keys = Object.keys(facts).sort();
    if (keys.length > 0) {
        lines.push(`facts keys: ${keys.join(", ")}`);
        for (const k of keys) {
            const v = facts[k];
            lines.push(`facts.${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`);
        }
    }
    else {
        lines.push("facts: (empty)");
    }
    return lines;
}
function makeFinding(id, domainId, title, description, evidence, remediationSteps) {
    return { id, domainId, severity: UNRATED, title, description, evidence, remediationSteps };
}
function websiteRules(input, evidence) {
    const findings = [];
    const facts = input.data.facts;
    if (Object.keys(facts).length === 0) {
        findings.push(makeFinding(`website-no-facts-${sanitizeId(input.targetId)}`, "application", "No security-related facts collected for website", "The website integration returned no facts.", evidence, ["Ensure the website integration collects at least headers or TLS metadata."]));
        return findings;
    }
    const hasHsts = "strictTransportSecurity" in facts || "strict-transport-security" in facts;
    if (!hasHsts) {
        findings.push(makeFinding(`website-missing-hsts-${sanitizeId(input.targetId)}`, "application", "Strict-Transport-Security not observed", "The collected facts do not include Strict-Transport-Security (HSTS).", evidence, ["Add Strict-Transport-Security response header."]));
    }
    const hasCsp = "contentSecurityPolicy" in facts || "content-security-policy" in facts;
    if (!hasCsp) {
        findings.push(makeFinding(`website-missing-csp-${sanitizeId(input.targetId)}`, "application", "Content-Security-Policy not observed", "The collected facts do not include Content-Security-Policy.", evidence, ["Add Content-Security-Policy response header."]));
    }
    return findings;
}
function repositoryRules(input, evidence) {
    const findings = [];
    const facts = input.data.facts;
    if (Object.keys(facts).length === 0) {
        findings.push(makeFinding(`repo-no-facts-${sanitizeId(input.targetId)}`, "application", "No security-related facts collected for repository", "The repository integration returned no facts.", evidence, ["Ensure the repository integration has read access and collects metadata."]));
        return findings;
    }
    const hasBranchProtection = "branchProtection" in facts || "branch_protection" in facts;
    if (!hasBranchProtection) {
        findings.push(makeFinding(`repo-branch-protection-${sanitizeId(input.targetId)}`, "application", "Branch protection status not observed", "Collected facts do not indicate branch protection.", evidence, ["Enable branch protection on the default branch."]));
    }
    return findings;
}
function cloudConfigRules(input, evidence) {
    const findings = [];
    const facts = input.data.facts;
    if (Object.keys(facts).length === 0) {
        findings.push(makeFinding(`cloud-no-facts-${sanitizeId(input.targetId)}`, "infrastructure", "No cloud configuration facts collected", "The cloud-config integration returned no facts.", evidence, ["Ensure the cloud integration has read-only access to configuration."]));
        return findings;
    }
    const hasEncryption = "encryptionAtRest" in facts || "encryption_at_rest" in facts || "encryption" in facts;
    if (!hasEncryption) {
        findings.push(makeFinding(`cloud-encryption-facts-${sanitizeId(input.targetId)}`, "data-protection", "Encryption-at-rest not indicated in collected facts", "The cloud configuration facts do not include encryption-at-rest details.", evidence, ["Enable encryption at rest for storage and database resources."]));
    }
    return findings;
}
function saasIdentityRules(input, evidence) {
    const findings = [];
    const facts = input.data.facts;
    if (Object.keys(facts).length === 0) {
        findings.push(makeFinding(`saas-no-facts-${sanitizeId(input.targetId)}`, "iam", "No identity or access facts collected", "The SaaS/identity integration returned no facts.", evidence, ["Ensure the identity integration has read-only access to relevant settings."]));
        return findings;
    }
    const hasMfa = "mfaEnabled" in facts || "mfa_enabled" in facts || "multiFactorAuth" in facts;
    if (!hasMfa) {
        findings.push(makeFinding(`saas-mfa-not-indicated-${sanitizeId(input.targetId)}`, "iam", "MFA status not present in identity facts", "Collected identity facts do not include multi-factor authentication status.", evidence, ["Enable MFA for all human users where supported."]));
    }
    return findings;
}
function sanitizeId(targetId) {
    return targetId.replace(/[^a-zA-Z0-9-_]/g, "-").slice(0, 32);
}
