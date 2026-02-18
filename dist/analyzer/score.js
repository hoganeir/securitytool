export function score(domains) {
    const domainScores = {};
    for (const d of domains) {
        domainScores[d.domainId] = scoreDomain(d.findings);
    }
    const overall = scoreOverall(Object.values(domainScores));
    return { overall, domains: domainScores };
}
function scoreDomain(findings) {
    if (findings.some((f) => f.severity === "RED"))
        return "RED";
    if (findings.filter((f) => f.severity === "YELLOW").length >= 2)
        return "YELLOW";
    return "GREEN";
}
function scoreOverall(domainScores) {
    if (domainScores.some((s) => s === "RED"))
        return "RED";
    if (domainScores.some((s) => s === "YELLOW"))
        return "YELLOW";
    return "GREEN";
}
