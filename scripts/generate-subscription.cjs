'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const V2Core = require('./v2core.cjs');

async function main() {
  const protocols = new Set(['vless', 'vmess', 'trojan', 'ss', 'hysteria2']);
  const result = await V2Core.run(
    {
      n: 450,
      protocols,
      discover: true,
      sources: V2Core.DEFAULT_SOURCES,
      maxAgeDays: 7
    },
    (url, options) => fetch(url, options),
    (message) => process.stdout.write(message + '\n')
  );

  if (result.allFailed) {
    throw new Error('تمام منابع دریافت کانفیگ ناموفق بودند؛ اشتراک قبلی حفظ شد.');
  }
  if (!result.count || !result.text.trim()) {
    throw new Error('هیچ کانفیگ معتبری پیدا نشد؛ اشتراک قبلی حفظ شد.');
  }

  const output = Buffer.from(result.text.trim() + '\n', 'utf8').toString('base64');
  const target = path.join(process.cwd(), 'subscription.txt');
  const temporary = target + '.tmp';
  await fs.writeFile(temporary, output + '\n', 'utf8');
  await fs.rename(temporary, target);

  process.stdout.write(
    JSON.stringify({ count: result.count, stats: result.stats, bytes: Buffer.byteLength(output) }, null, 2) + '\n'
  );
}

main().catch((error) => {
  process.stderr.write((error && error.stack) || String(error));
  process.exitCode = 1;
});
