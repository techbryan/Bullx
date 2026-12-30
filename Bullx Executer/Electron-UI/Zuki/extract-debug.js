const extract = require('extract-zip');
const path = require('path');
const fs = require('fs');

const zip = process.argv[2];
const dir = process.argv[3];

extract(zip, { dir })
  .then(() => {
    const entries = fs.readdirSync(dir);
    console.log('OK entries=' + entries.length);
    console.log(entries.slice(0, 15).join('\n'));
  })
  .catch((err) => {
    console.error('FAIL', err);
    process.exit(1);
  });
