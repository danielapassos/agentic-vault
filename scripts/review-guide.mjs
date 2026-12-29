// Print candidates from the local source tree only. This never updates trust pins.
import {createHash} from 'node:crypto';
import {guide} from './guide.mjs';
import {fixtureIndex} from '../tests/guide-index-fixture.mjs';

const {manual, sections} = guide();
const {manifest, digest} = fixtureIndex(sections);
switch (process.argv[2]) {
  case 'manual':
    process.stdout.write(manual);
    break;
  case 'index':
    console.log(JSON.stringify(manifest, null, 2));
    break;
  case 'pages':
    console.log(JSON.stringify(sections, null, 2));
    break;
  case undefined:
    console.log('Guide version ', manifest.version);
    console.log('Pages         ', Object.keys(sections).length);
    console.log('Manual SHA-256', createHash('sha256').update(manual).digest('hex'));
    console.log('Index SHA-256 ', digest);
    break;
  default:
    console.error('Usage   node scripts/review-guide.mjs [manual|index|pages]');
    process.exitCode = 2;
}
