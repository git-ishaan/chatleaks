import type { RuleSpec } from "./index.js";

/**
 * Rules chatleaks adds on top of gitleaks: things people paste into chats that gitleaks covers only
 * partly, plus the AWS secret access key, which is needed to check an AWS access key.
 */
export const EXTRA_RULES: RuleSpec[] = [
  {
    id: "aws-secret-access-key",
    description: "AWS secret access key next to an access key name or variable.",
    // aws_secret_access_key = "…", AWS_SECRET_ACCESS_KEY=…, "SecretAccessKey": "…"
    regex: { source: "(?:aws_?secret_?access_?key|secret_?access_?key|aws_?secret)[\"'`]?\\s*[:=]\\s*[\"'`]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", flags: "i" },
    entropy: 4,
    keywords: ["secret_access_key", "secretaccesskey", "aws_secret", "secret-access-key", "awssecret"],
    allowlists: [],
  },
  {
    id: "database-url",
    description: "Database connection string with an embedded password.",
    regex: {
      source: "\\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|redis|rediss|amqps?|mssql|sqlserver|cockroachdb|clickhouse)://[^\\s:/@'\"`]+:[^\\s@'\"`]{3,}@[^\\s/'\"`?#]+[^\\s'\"`]*)",
      flags: "i",
    },
    keywords: ["postgres://", "postgresql://", "mysql://", "mariadb://", "mongodb://", "mongodb+srv://", "redis://", "rediss://", "amqp://", "amqps://", "mssql://", "sqlserver://", "cockroachdb://", "clickhouse://"],
    allowlists: [
      {
        target: "secret",
        condition: "OR",
        // Placeholders people use in examples: user:password@, ${DB_PASSWORD}, <password>
        regexes: [{ source: "://[^:]+:(?:password|pass|pwd|secret|changeme|\\*+|x+|<[^>]+>|\\$\\{?[A-Z_]+\\}?|%[A-Z_]+%)@", flags: "i" }],
        stopwords: ["localhost:5432/test", "example.com"],
      },
    ],
  },
];

/**
 * Changes to converted gitleaks rules. gitleaks' short-lived Bedrock rule is only the fixed token prefix
 * ("bedrock-api-key-" + base64 of "bedrock.amazonaws.com"), so every real token became the same finding and
 * --redact replaced the prefix but left the rest of the token. This captures the whole token, and the
 * bare prefix (quoted from the rule itself) no longer matches.
 */
export const RULE_OVERRIDES: Record<string, Pick<RuleSpec, "regex">> = {
  "aws-amazon-bedrock-api-key-short-lived": { regex: { source: "bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/]{20,}={0,2}", flags: "" } },
};
