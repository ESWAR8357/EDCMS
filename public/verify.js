"use strict";
const b64 = str => Uint8Array.from(atob(str.replace(/-/g, "+").replace(/_/g, "/")), ch=>ch.charCodeAt(0));
const extract = text => {
  text = text.trim();
  if (text.includes("#")) {
    return new URLSearchParams(text.split("#").pop()).get("cert") || "";
  }
  return text;
};
async function verifyCertificate(code, spki) {
  if (!/^[A-Za-z0-9_-]{20,1450}\.[A-Za-z0-9_-]{86}$/.test(code)) return null;
  const [body,sig] = code.split(".");
  const bytes = b64(body);
  const key = await crypto.subtle.importKey("spki", b64(spki), {name:"ECDSA",namedCurve:"P-256"}, false, ["verify"]);
  if (!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"}, key, b64(sig), bytes)) return null;
  const fields = new TextDecoder("utf-8",{fatal:true}).decode(bytes).split("\n");
  if (fields.length !== 5 || fields[0] !== "EDCMS1" || !/^[0-9a-f-]{36}$/.test(fields[1]) ||
      !/^\d{4}-\d{2}-\d{2}$/.test(fields[4]) || !fields[2] || !fields[3]) return null;
  const [,certificateId,participant,event,date] = fields;
  return {certificateId,participant,event,date};
}
if (typeof module === "object") module.exports = {extract,verifyCertificate};
if (typeof document !== "undefined") {
  const get = id => document.getElementById(id);
  let request = 0;
  async function display(text) {
    const ownRequest = ++request;
    get("result").hidden=false; get("fields").hidden=true; get("status").textContent="Checking…";
    get("detail").textContent=""; get("result").className="card";
    try {
      const response=await fetch("issuer-key.txt",{cache:"no-cache"});
      if (!response.ok) throw new Error("Key unavailable");
      const key=(await response.text()).trim();
      if (!/^[A-Za-z0-9+/]{80,180}={0,2}$/.test(key)) throw new Error("Key not configured");
      const data=await verifyCertificate(extract(text),key);
      if(ownRequest!==request)return;
      if(!data) {
        get("result").classList.add("bad");get("status").textContent="Not verified";
        get("detail").textContent="This code is invalid or was not signed by this issuer.";
      } else {
        Object.entries(data).forEach(([id,value])=>{get(id).textContent=value;});
        get("result").classList.add("good");get("fields").hidden=false;get("status").textContent="Verified certificate";
        get("detail").textContent="These details were signed by the configured event issuer.";
      }
    } catch (_) {
      if(ownRequest!==request)return;
      get("result").classList.add("bad");get("status").textContent="Cannot check certificate";
      get("detail").textContent="The verification key or browser security feature is unavailable.";
    }
  }
  get("lookup").addEventListener("submit",e=>{e.preventDefault(); display(get("link").value);});
  const code=extract(location.hash);
  if(code) display(code);
}
