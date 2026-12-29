// Tests only. This models a release packaged independently of incoming replies.
import {createHash} from 'node:crypto';

export function fixtureIndex(pages){
  const rows=pages.index.body.split('\n').filter(s=>s.startsWith('- ')).map(line=>line.split(' — ').at(-1).split(', '));
  const manifest={version:pages.index.version,index:pages.index.pageSha256,
    chapters:rows.map(ids=>[ids[0],...ids.map(id=>pages[id].pageSha256)])};
  return fixturePin(manifest);
}

export function fixturePin(manifest){
  return {manifest,digest:createHash('sha256').update(JSON.stringify(manifest)).digest('hex')};
}
