// Test-only SQLite implementation of the small D1 interface used in the Worker.
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
export function localDB(){
 const db=new DatabaseSync(':memory:');
 for(const step of JSON.parse(readFileSync(new URL('../drizzle/meta/_journal.json',import.meta.url),'utf8')).entries){
   db.exec(readFileSync(new URL('../drizzle/'+step.tag+'.sql',import.meta.url),'utf8'));
 }
 return {
  prepare(sql){return {bind(...args){
   const s=db.prepare(sql);
   const all=()=>({results:s.all(...args)});
   return {first:()=>s.get(...args)||null,all,run:()=>s.columns().length?all():({meta:s.run(...args)})};
  }}},
  batch(stmts){db.exec('BEGIN');try{const result=stmts.map(s=>s.run());db.exec('COMMIT');return result}catch(err){db.exec('ROLLBACK');throw err}},
  close(){db.close()}
 };
}
