import assert from 'node:assert/strict';
import {randomBytes, randomUUID} from 'node:crypto';
import {once} from 'node:events';
import {test} from 'node:test';
import jpeg from 'jpeg-js';
import jwt from 'jsonwebtoken';
import pg from 'pg';

test('permisos, formato, tamaño y cambio de referencia de fotos', async t => {
  process.env.DATABASE_URL = 'postgres://local:local@127.0.0.1:1/local';
  process.env.JWT_SECRET = randomBytes(32).toString('hex');
  const medico = {id: randomUUID(), nombre: 'Ana', especialidad: 'Pediatría', activo: true, imagen_id: null};
  let foto;
  let escrituras = 0;
  t.mock.method(pg.Pool.prototype, 'query', async (sql, params) => {
    if (sql.startsWith('UPDATE medicos SET nombre=')) {
      escrituras++;
      assert.equal(params[3], medico.id);
      if (params[2]) {
        foto = params[2];
        medico.imagen_id = randomUUID();
      }
      return {rows: [{...medico}]};
    }
    if (sql.startsWith('SELECT imagen_jpeg')) {
      return {rows: params[1] === medico.imagen_id ? [{imagen_jpeg: foto}] : []};
    }
    assert.match(sql, /^SELECT id, nombre, especialidad, activo, imagen_id FROM medicos/);
    return {rows: [{...medico}]};
  });
  const {app} = await import('../src/server.js');
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.close(); });
  const base = `http://127.0.0.1:${server.address().port}/api/medicos`;
  const token = rol => `Bearer ${jwt.sign({id: randomUUID(), rol}, process.env.JWT_SECRET)}`;
  const recepcion = token('RECEPCIONISTA');
  const paciente = token('PACIENTE');
  const datos = {nombre: medico.nombre, especialidad: medico.especialidad};
  const jpegDe = (valor, width = 1) => jpeg.encode({
    width, height: 1, data: Buffer.alloc(width * 4, valor)
  }).data;
  const decodificar = t.mock.method(jpeg, 'decode');
  const primera = jpegDe(70);
  const segunda = jpegDe(190);
  const editar = (authorization, imagen) => fetch(`${base}/${medico.id}`, {
    method: 'PUT',
    headers: {'Content-Type': 'application/json', ...(authorization ? {authorization} : {})},
    body: JSON.stringify({...datos, imagen})
  });

  assert.equal((await editar(null, primera.toString('base64'))).status, 401);
  assert.equal((await editar(paciente, primera.toString('base64'))).status, 403);
  assert.equal((await editar(token('MEDICO'), primera.toString('base64'))).status, 403);
  assert.equal((await editar(recepcion, 'no es base64')).status, 400);
  assert.equal((await editar(recepcion, Buffer.from([255, 216, 255, 217]).toString('base64'))).status, 400);
  assert.equal((await editar(recepcion, jpegDe(70, 513).toString('base64'))).status, 400);
  assert.equal((await editar(recepcion, Buffer.alloc(512 * 1024 + 1).toString('base64'))).status, 400);
  assert.equal(escrituras, 0);
  assert.equal(decodificar.mock.callCount(), 0);

  const alta = await editar(recepcion, primera.toString('base64'));
  assert.equal(alta.status, 200);
  const anterior = (await alta.json()).imagen_id;
  assert.ok(anterior);
  assert.equal((await (await editar(recepcion)).json()).imagen_id, anterior);

  const reemplazo = await editar(recepcion, segunda.toString('base64'));
  assert.equal(reemplazo.status, 200);
  const actualizado = (await reemplazo.json()).imagen_id;
  assert.ok(actualizado);
  assert.notEqual(actualizado, anterior);
  const headers = {authorization: paciente};
  assert.equal((await (await fetch(base, {headers})).json())[0].imagen_id, actualizado);
  assert.equal((await fetch(`${base}/${medico.id}/imagen/${anterior}`, {headers})).status, 404);
  const imagen = await fetch(`${base}/${medico.id}/imagen/${actualizado}`, {headers});
  assert.equal(imagen.status, 200);
  assert.match(imagen.headers.get('content-type'), /^image\/jpeg/);
  assert.deepEqual(Buffer.from(await imagen.arrayBuffer()), segunda);
  assert.equal(decodificar.mock.callCount(), 2);
});
