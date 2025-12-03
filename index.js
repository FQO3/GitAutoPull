const express = require("express");
const crypto = require("crypto");
const bodyParser = require("body-parser");
const { exec } = require("child_process");

const app = express();
const PORT = 5000;

// 你的 Webhook Secret（在 GitHub/GitLab Webhook 设置里保持一致）
const SECRET = "your_webhook_secret";

// 仓库所在目录（不同系统只改这一行即可）
const REPO_DIR =
    process.platform === "win32"
        ? "C:\\path\\to\\your\\repo"   // Windows 路径示例
        : "/path/to/your/repo";       // Linux / macOS 路径示例

// 保留原始 body 以用于签名校验
app.use(
    bodyParser.json({
        verify: (req, res, buf) => {
            req.rawBody = buf;
        },
    })
);

// 校验 GitHub X-Hub-Signature-256（如果用 GitLab / Gitea 可再改）
function verifyGitHubSignature(req) {
    const signature = req.headers["x-hub-signature-256"] || "";
    const [algo, hash] = signature.split("=");
    if (algo !== "sha256" || !hash) return false;

    const hmac = crypto.createHmac("sha256", SECRET);
    hmac.update(req.rawBody);
    const digest = hmac.digest("hex");

    try {
        return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(digest));
    } catch (e) {
        return false;
    }
}

app.post("/webhook", (req, res) => {
    // 1. 校验签名
    if (!verifyGitHubSignature(req)) {
        console.log("Invalid signature, reject");
        return res.status(403).send("Invalid signature");
    }

    // 2. 事件过滤（这里只处理 push）
    const event = req.headers["x-github-event"] || "";
    if (event !== "push") {
        console.log(`Ignored event: ${event}`);
        return res.send("ignored");
    }

    console.log("Valid push event received, start updating repo...");

    // 3. 在不同系统下拼出合适的命令
    //    - Windows: 使用 && 链接命令同样可用
    //    - 这里只做最简单的 git pull
    const cdCmd =
        process.platform === "win32"
            ? `cd /d "${REPO_DIR}"` // /d 支持切换盘符
            : `cd "${REPO_DIR}"`;
    const gitCmd = "git pull --rebase";

    const fullCmd = `${cdCmd} && ${gitCmd}`;

    exec(fullCmd, (error, stdout, stderr) => {
        if (error) {
            console.error("Git pull error:", error.message);
            console.error(stderr);
            return res.status(500).send("git pull failed");
        }

        console.log(stdout);
        res.send("ok");
    });
});

// 简单健康检查
app.get("/", (req, res) => {
    res.send("Git Webhook is running.");
});

app.listen(PORT, () => {
    console.log(`Git Webhook server listening on port ${PORT}`);
    console.log(`Repo dir: ${REPO_DIR}`);
});