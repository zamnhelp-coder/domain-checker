'use strict';
// Vercel serverless wrapper: reuses server.js without starting a listener.
const http = require('http');
let handler;
const orig = http.createServer;
http.createServer = (h) => { handler = h; return { listen() {} }; };
require('../server.js');
http.createServer = orig;
module.exports = (req, res) => handler(req, res);
