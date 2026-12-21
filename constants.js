const ROLE = {
    PLAYER: 0,
    MANAGER: 1,
    SUPER_ADMIN: 2
};

// 每个部署独立生成签名密钥。通过环境变量配置的实例沿用原值。
function loadJwtSecret() {
    if (process.env.JWT_SECRET?.trim()) return process.env.JWT_SECRET;
    const fs = require('node:fs');
    const path = require('node:path');
    const { randomBytes } = require('node:crypto');
    const dir = path.join(__dirname, 'data');
    const file = path.join(dir, '.jwt-secret');
    fs.mkdirSync(dir, { recursive: true });
    try {
        fs.writeFileSync(file, randomBytes(48).toString('hex'), { flag: 'wx', mode: 0o600 });
    } catch (error) {
        if (error.code !== 'EEXIST') throw error;
    }
    const secret = fs.readFileSync(file, 'utf8').trim();
    if (!secret) throw new Error('签名密钥文件为空，请检查 data/.jwt-secret 或设置 JWT_SECRET');
    return secret;
}

const JWT_SECRET = loadJwtSecret();
const BCRYPT_ROUNDS = 10;

module.exports = { ROLE, JWT_SECRET, BCRYPT_ROUNDS };
