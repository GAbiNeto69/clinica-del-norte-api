import 'dotenv/config';
import express from 'express';import cors from 'cors';import pg from 'pg';import bcrypt from 'bcryptjs';import jwt from 'jsonwebtoken';import {z} from 'zod';
const app=express();app.use(cors());app.use(express.json());
if(!process.env.DATABASE_URL||!process.env.JWT_SECRET||process.env.JWT_SECRET.length<32)throw Error('Configure DATABASE_URL y JWT_SECRET seguro');
const pool=new pg.Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:true}});
const asyncRoute=f=>(req,res,next)=>Promise.resolve(f(req,res,next)).catch(next);
const auth=(req,res,next)=>{try{req.user=jwt.verify((req.headers.authorization||'').replace(/^Bearer /,''),process.env.JWT_SECRET);next()}catch{res.status(401).json({error:'No autenticado'})}};
const roles=(...allowed)=>(req,res,next)=>allowed.includes(req.user.rol)?next():res.status(403).json({error:'Sin permiso'});
const id=z.string().uuid();const fecha=z.string().regex(/^\d{4}-\d{2}-\d{2}$/);const hora=z.string().regex(/^\d{2}:\d{2}(:\d{2})?$/);
const medicoSchema=z.object({nombre:z.string().min(2),especialidad:z.string().min(2)});
const citaSchema=z.object({medico_id:id,fecha,hora,paciente_id:id.optional()});
const bad=(res,e)=>res.status(400).json({error:e.message});
const registroSchema = z.object({
  nombre: z.string().trim().min(2).max(120),
  email: z.string().trim().email().max(254).transform(email => email.toLowerCase()),
  password: z.string().min(8).refine(password => Buffer.byteLength(password, 'utf8') <= 72)
});

app.post('/api/auth/register', asyncRoute(async (req, res) => {
  const registro = registroSchema.safeParse(req.body);
  if (!registro.success) {
    return res.status(400).json({error: 'Ingresa un nombre y correo válidos y una contraseña de al menos 8 caracteres y hasta 72 bytes.'});
  }
  const {nombre, email, password} = registro.data;
  const hash = await bcrypt.hash(password, 12);
  const {rows} = await pool.query(
    "INSERT INTO usuarios(nombre, email, password_hash, rol) " +
    "SELECT $1, $2, $3, 'PACIENTE' WHERE NOT EXISTS (SELECT 1 FROM usuarios WHERE lower(email) = $2) " +
    "ON CONFLICT (email) DO NOTHING RETURNING id, nombre, email, rol",
    [nombre, email, hash]
  );
  if (!rows.length) return res.status(409).json({error: 'El correo ya está registrado.'});
  res.status(201).json({usuario: rows[0]});
}));

app.post('/api/auth/login',asyncRoute(async(req,res)=>{const parsed=z.object({email:z.string().email(),password:z.string().min(1)}).safeParse(req.body);if(!parsed.success)return bad(res,parsed.error);const {rows}=await pool.query('SELECT * FROM usuarios WHERE email=$1',[parsed.data.email]);const u=rows[0];if(!u||!(await bcrypt.compare(parsed.data.password,u.password_hash)))return res.status(401).json({error:'Credenciales incorrectas'});const token=jwt.sign({id:u.id,rol:u.rol,medico_id:u.medico_id},process.env.JWT_SECRET,{expiresIn:'8h'});res.json({token,usuario:{id:u.id,nombre:u.nombre,rol:u.rol,medico_id:u.medico_id}})}));
app.use('/api',auth);
app.get('/api/medicos',asyncRoute(async(req,res)=>res.json((await pool.query('SELECT * FROM medicos WHERE activo=true ORDER BY nombre')).rows)));
app.get('/api/medicos/:id',asyncRoute(async(req,res)=>{if(!id.safeParse(req.params.id).success)return res.sendStatus(400);const r=await pool.query('SELECT * FROM medicos WHERE id=$1',[req.params.id]);res.status(r.rowCount?200:404).json(r.rows[0]||{error:'No encontrado'})}));
app.post('/api/medicos',roles('RECEPCIONISTA'),asyncRoute(async(req,res)=>{const v=medicoSchema.safeParse(req.body);if(!v.success)return bad(res,v.error);const r=await pool.query('INSERT INTO medicos(nombre,especialidad) VALUES($1,$2) RETURNING *',[v.data.nombre,v.data.especialidad]);res.status(201).json(r.rows[0])}));
app.put('/api/medicos/:id',roles('RECEPCIONISTA'),asyncRoute(async(req,res)=>{const v=medicoSchema.safeParse(req.body);if(!v.success||!id.safeParse(req.params.id).success)return res.sendStatus(400);const r=await pool.query('UPDATE medicos SET nombre=$1,especialidad=$2 WHERE id=$3 RETURNING *',[v.data.nombre,v.data.especialidad,req.params.id]);res.status(r.rowCount?200:404).json(r.rows[0]||{error:'No encontrado'})}));
app.delete('/api/medicos/:id',roles('RECEPCIONISTA'),asyncRoute(async(req,res)=>{if(!id.safeParse(req.params.id).success)return res.sendStatus(400);await pool.query('UPDATE medicos SET activo=false WHERE id=$1',[req.params.id]);res.sendStatus(204)}));
const scope=u=>u.rol==='PACIENTE'?['paciente_id',u.id]:u.rol==='MEDICO'?['medico_id',u.medico_id]:[null,null];
app.get('/api/citas',asyncRoute(async(req,res)=>{const [field,value]=scope(req.user);const q=field?`SELECT * FROM citas WHERE ${field}=$1 ORDER BY fecha,hora`:'SELECT * FROM citas ORDER BY fecha,hora';res.json((await pool.query(q,field?[value]:[])).rows)}));
app.get('/api/citas/:id',asyncRoute(async(req,res)=>{if(!id.safeParse(req.params.id).success)return res.sendStatus(400);const [field,value]=scope(req.user);const r=await pool.query('SELECT * FROM citas WHERE id=$1'+(field?` AND ${field}=$2`:''),field?[req.params.id,value]:[req.params.id]);res.status(r.rowCount?200:404).json(r.rows[0]||{error:'No encontrado'})}));
async function reservar(user,data,client){const v=citaSchema.parse(data);const paciente=user.rol==='PACIENTE'?user.id:v.paciente_id;if(!paciente)throw Object.assign(Error('paciente_id requerido'),{status:400});const r=await client.query('INSERT INTO citas(medico_id,paciente_id,fecha,hora) VALUES($1,$2,$3,$4) RETURNING *',[v.medico_id,paciente,v.fecha,v.hora]);return r.rows[0]}
app.post('/api/citas',roles('PACIENTE','RECEPCIONISTA'),asyncRoute(async(req,res)=>{const r=await reservar(req.user,req.body,pool);res.status(201).json(r)}));
app.put('/api/citas/:id',roles('RECEPCIONISTA'),asyncRoute(async(req,res)=>{const v=citaSchema.safeParse(req.body);if(!v.success||!id.safeParse(req.params.id).success)return res.sendStatus(400);const r=await pool.query('UPDATE citas SET medico_id=$1,fecha=$2,hora=$3,updated_at=now() WHERE id=$4 AND estado=$5 RETURNING *',[v.data.medico_id,v.data.fecha,v.data.hora,req.params.id,'RESERVADA']);res.status(r.rowCount?200:404).json(r.rows[0]||{error:'No encontrado'})}));
app.delete('/api/citas/:id',asyncRoute(async(req,res)=>{if(!id.safeParse(req.params.id).success)return res.sendStatus(400);if(req.user.rol==='MEDICO')return res.sendStatus(403);const params=[req.params.id];let where='id=$1';if(req.user.rol==='PACIENTE'){params.push(req.user.id);where+=' AND paciente_id=$2'}const r=await pool.query(`UPDATE citas SET estado='CANCELADA',updated_at=now() WHERE ${where} RETURNING *`,params);res.status(r.rowCount?200:404).json(r.rows[0]||{error:'No encontrado'})}));
app.get('/api/agenda',roles('MEDICO','RECEPCIONISTA'),asyncRoute(async(req,res)=>{const m=req.user.rol==='MEDICO'?req.user.medico_id:req.query.medico_id;if(!m||!id.safeParse(m).success)return res.sendStatus(400);res.json((await pool.query('SELECT * FROM citas WHERE medico_id=$1 ORDER BY fecha,hora',[m])).rows)}));
app.get('/api/reportes/citas-por-medico',roles('RECEPCIONISTA'),asyncRoute(async(req,res)=>{const v=z.object({desde:fecha,hasta:fecha}).safeParse(req.query);if(!v.success)return bad(res,v.error);res.json((await pool.query('SELECT medico_id,count(*)::int total FROM citas WHERE fecha BETWEEN $1 AND $2 AND estado=$3 GROUP BY medico_id',[v.data.desde,v.data.hasta,'RESERVADA'])).rows)}));
app.post('/api/sync/operaciones',roles('PACIENTE','RECEPCIONISTA'),asyncRoute(async(req,res)=>{const v=z.object({uuid:id,tipo:z.enum(['RESERVAR','CANCELAR']),payload:z.record(z.any())}).safeParse(req.body);if(!v.success)return bad(res,v.error);const c=await pool.connect();try{await c.query('BEGIN');await c.query('SELECT pg_advisory_xact_lock(hashtext($1))',[v.data.uuid]);let existing=await c.query('SELECT respuesta FROM operaciones WHERE id=$1 AND usuario_id=$2',[v.data.uuid,req.user.id]);if(existing.rowCount){await c.query('COMMIT');return res.json(existing.rows[0].respuesta)}let result;if(v.data.tipo==='RESERVAR')result=await reservar(req.user,v.data.payload,c);else{const cid=id.parse(v.data.payload.id);const params=[cid];let q="UPDATE citas SET estado='CANCELADA',updated_at=now() WHERE id=$1";if(req.user.rol==='PACIENTE'){params.push(req.user.id);q+=' AND paciente_id=$2'}const r=await c.query(q+' RETURNING *',params);if(!r.rowCount)throw Object.assign(Error('Cita no encontrada o sin permiso'),{status:404});result=r.rows[0]}const response={estado:'SINCRONIZADO',cita:result};await c.query('INSERT INTO operaciones(id,usuario_id,respuesta) VALUES($1,$2,$3)',[v.data.uuid,req.user.id,response]);await c.query('COMMIT');res.json(response)}catch(e){await c.query('ROLLBACK');throw e}finally{c.release()}}));
app.use((err,req,res,next)=>{if(err instanceof z.ZodError)return res.status(400).json({error:err.issues});if(err.code==='23505')return res.status(409).json({error:'Horario ocupado o registro duplicado'});console.error(err);res.status(err.status||500).json({error:err.status?err.message:'Error interno'})});
app.listen(Number(process.env.PORT||3000),()=>console.log('API lista'));
