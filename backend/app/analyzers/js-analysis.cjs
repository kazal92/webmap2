#!/usr/bin/env node
"use strict";

/**
 * WebMap2 Clean-Room Babel AST Analyzer (Round 2 Hardened)
 *
 * Extracts:
 * - Direct HTTP sinks: fetch (+ Request), axios, axios.create instances, destructured clients,
 *   XMLHttpRequest.open (+ recursive xhr.send body), $.ajax/$.post/$.get/$.getJSON, sendBeacon
 * - N-hop Sink -> Caller propagation across FunctionDeclaration, ArrowFunction, ObjectMethod,
 *   ClassMethod, and ObjectProperty helpers (both URL-parameterized and payload-wrapping helpers)
 * - TypeScript assertion unwrapping, `new URL(path, base)` resolution, `const` config objects
 * - Request parameter keys (object literal, const object vars, FormData, URLSearchParams, query strings)
 * - Plausible URL/path STRING literals (bounded by maxStringRefs, noise-filtered)
 */

const fs = require("fs");
const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;

const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "options"]);
const AXIOS_SIGNATURE_PROPS = new Set(["AxiosHeaders", "AxiosError", "isAxiosError", "HttpStatusCode", "getAdapter"]);
const GENERIC_METHOD_NAMES = new Set([
  "get",
  "set",
  "create",
  "update",
  "delete",
  "remove",
  "add",
  "list",
  "save",
  "init",
  "open",
  "close",
  "send",
  "emit",
  "on",
  "off",
  "run",
  "render",
  "setup",
  "mount",
  "clear",
  "reset",
  "load",
  "fetch",
  "find",
  "check",
  "handle",
  "call",
  "apply",
  "bind",
  "then",
  "catch",
  "finally",
]);
const WRAPPER_CONFIG_KEYS = new Set([
  "url",
  "method",
  "type",
  "baseurl",
  "headers",
  "responsetype",
  "timeout",
  "withcredentials",
  "anonymous",
  "sessioncleanup",
  "multipart",
]);

const PARSER_PLUGINS = [
  "jsx",
  "typescript",
  "decorators-legacy",
  "classProperties",
  "classPrivateProperties",
  "classPrivateMethods",
  "dynamicImport",
  "optionalChaining",
  "nullishCoalescingOperator",
  "topLevelAwait",
  "importMeta",
  "objectRestSpread",
];

function parseSource(code) {
  try {
    return parser.parse(code, {
      sourceType: "unambiguous",
      errorRecovery: true,
      plugins: PARSER_PLUGINS,
    });
  } catch {
    return parser.parse(code, {
      sourceType: "script",
      errorRecovery: true,
      plugins: PARSER_PLUGINS.filter((p) => p !== "topLevelAwait"),
    });
  }
}

function unwrapExpr(node) {
  let cur = node;
  while (
    cur &&
    (cur.type === "TSAsExpression" ||
      cur.type === "TSTypeAssertion" ||
      cur.type === "TSNonNullExpression" ||
      cur.type === "TSSatisfiesExpression" ||
      cur.type === "ParenthesizedExpression")
  ) {
    cur = cur.expression;
  }
  return cur;
}

function getPropName(node) {
  if (!node) return null;
  if (node.type === "Identifier") return node.name;
  if (node.type === "StringLiteral") return node.value;
  return null;
}

function makeSnippet(code, node) {
  if (!node || typeof node.start !== "number" || typeof node.end !== "number") return "";
  return code.slice(node.start, Math.min(node.end, node.start + 240)).replace(/\s+/g, " ").trim();
}

function locFromNode(node, code) {
  const loc = node && node.loc ? node.loc : { start: { line: 1, column: 0 }, end: { line: 1, column: 0 } };
  return {
    line: loc.start.line,
    col: loc.start.column,
    end_line: loc.end.line,
    end_col: loc.end.column,
    start_offset: typeof node.start === "number" ? node.start : 0,
    end_offset: typeof node.end === "number" ? node.end : 0,
    snippet: makeSnippet(code, node),
  };
}

function parseQueryKeys(str) {
  const idx = str.indexOf("?");
  if (idx === -1) return [];
  const q = str.slice(idx + 1).split("#")[0];
  const keys = new Set();
  for (const part of q.split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    const rawKey = eq === -1 ? part : part.slice(0, eq);
    const cleaned = rawKey.replace(/\$\{[^}]+\}/g, "").trim();
    if (cleaned && /^[A-Za-z0-9_.\-\[\]]+$/.test(cleaned)) {
      keys.add(cleaned);
    }
  }
  return Array.from(keys);
}

function looksLikeEndpointString(str) {
  if (!str || typeof str !== "string") return false;
  const s = str.trim();
  if (s.length < 2 || s.length > 400) return false;
  if (/[\s\r\n\t"'<>\\`]/.test(s)) return false;
  if (/^\/[a-zA-Z]$/.test(s)) return false;
  if (/^\/\/[#@]/.test(s) || s.startsWith("/*") || s.endsWith("*/")) return false;
  if (/^(?:data|mailto|javascript|tel|blob|about|urn|webpack):/i.test(s)) return false;
  if (/^https?:\/\/(?:www\.w3\.org|schemas\.|purl\.org)/i.test(s)) return false;
  if (/^(?:application|text|image|audio|video|font|multipart)\/[a-z0-9.+_-]+$/i.test(s)) return false;
  if (/^\/?\d{2,4}\/\d{1,2}(?:\/\d{1,4})?$/.test(s)) return false;
  // Filter regex-like strings e.g. /^api\/v1/[gim]
  if (s.startsWith("/") && /[\\^$()\[\]*+]/.test(s) && !s.includes("${")) return false;
  if (/^https?:\/\/[^\s/]+/i.test(s)) return true;
  if (/^\/\/[a-z0-9.-]+\.[a-z]{2,}\//i.test(s)) return true;
  if (s.startsWith("/") && s.length > 1 && !s.startsWith("//")) return true;
  if ((s.startsWith("./") || s.startsWith("../")) && s.length > 2) return true;
  if (/\.(?:do|jsp|jspx|aspx|asp|php|action)(?:\?|$)/i.test(s)) return true;
  return false;
}

function getMemberChain(node) {
  const parts = [];
  let cur = unwrapExpr(node);
  while (cur && cur.type === "MemberExpression" && !cur.computed) {
    const p = getPropName(cur.property);
    if (!p) return null;
    parts.unshift(p);
    cur = unwrapExpr(cur.object);
  }
  if (cur && cur.type === "Identifier") {
    parts.unshift(cur.name);
    return parts;
  }
  if (cur && cur.type === "ThisExpression") {
    parts.unshift("this");
    return parts;
  }
  return null;
}

function joinUrlWithBase(pathVal, baseVal) {
  if (!pathVal) return baseVal || "";
  if (/^https?:\/\//i.test(pathVal)) return pathVal;
  if (!baseVal) return pathVal;
  try {
    return new URL(pathVal, baseVal).href;
  } catch {
    return baseVal.replace(/\/+$/, "") + "/" + pathVal.replace(/^\/+/, "");
  }
}

function collectSymbolTables(ast) {
  const stringVars = new Map();
  const objectVars = new Map();
  const objectKeysVars = new Map();
  const objectExprNodes = new Map();
  const formDataVars = new Map();
  const urlSearchVars = new Map();
  const axiosInstances = new Map();
  const axiosModuleNames = new Set(["axios"]);
  const identAliases = new Map();
  const pendingCreateCalls = [];
  const destructuredClients = new Map();
  const destructuredPatterns = [];
  const functions = new Map();
  const functionDefCounts = new Map();
  const classMethodKeys = new Set();
  const varDefCounts = new Map();

  function bumpVarDef(name) {
    if (!name) return;
    varDefCounts.set(name, (varDefCounts.get(name) || 0) + 1);
  }

  function evalSimpleExpr(rawNode, depth = 0) {
    if (depth > 12) return null;
    const node = unwrapExpr(rawNode);
    if (!node) return null;
    if (node.type === "StringLiteral") return { value: node.value, dynamic: false };
    if (node.type === "Identifier") {
      if (stringVars.has(node.name)) return { value: stringVars.get(node.name), dynamic: false };
      return null;
    }
    if (node.type === "MemberExpression" && !node.computed) {
      const objNode = unwrapExpr(node.object);
      if (objNode && objNode.type === "Identifier") {
        const obj = objectVars.get(objNode.name);
        const prop = getPropName(node.property);
        if (obj && prop && obj.has(prop)) {
          return { value: obj.get(prop), dynamic: false };
        }
      }
    }
    if (node.type === "NewExpression" && node.callee.type === "Identifier" && node.callee.name === "URL") {
      const pEv = evalSimpleExpr(node.arguments[0], depth + 1);
      const bEv = evalSimpleExpr(node.arguments[1], depth + 1);
      if (pEv && bEv && !bEv.dynamic) {
        return {
          value: joinUrlWithBase(pEv.value, bEv.value),
          dynamic: pEv.dynamic,
        };
      }
    }
    if (node.type === "TemplateLiteral") {
      let out = "";
      let dynamic = false;
      for (let i = 0; i < node.quasis.length; i++) {
        out += node.quasis[i].value.cooked ?? node.quasis[i].value.raw ?? "";
        if (i < node.expressions.length) {
          const expr = unwrapExpr(node.expressions[i]);
          const res = evalSimpleExpr(expr, depth + 1);
          if (res && !res.dynamic) {
            out += res.value;
          } else {
            dynamic = true;
            const hint = expr && expr.type === "Identifier" ? expr.name : "param";
            out += `\${${hint}}`;
          }
        }
      }
      return { value: out, dynamic };
    }
    if (node.type === "BinaryExpression" && node.operator === "+") {
      const l = evalSimpleExpr(node.left, depth + 1);
      const r = evalSimpleExpr(node.right, depth + 1);
      if (l && r) return { value: l.value + r.value, dynamic: l.dynamic || r.dynamic };
      if (l && !r) {
        const rightU = unwrapExpr(node.right);
        const hint = rightU && rightU.type === "Identifier" ? rightU.name : "param";
        return { value: l.value + `\${${hint}}`, dynamic: true };
      }
      if (!l && r) {
        const leftU = unwrapExpr(node.left);
        const hint = leftU && leftU.type === "Identifier" ? leftU.name : "param";
        return { value: `\${${hint}}` + r.value, dynamic: true };
      }
    }
    return null;
  }

  function extractKeysFromObjectExpr(rawObjNode, outSet) {
    const objNode = unwrapExpr(rawObjNode);
    if (!objNode || objNode.type !== "ObjectExpression") return;
    for (const prop of objNode.properties) {
      if (prop.type === "ObjectProperty" || prop.type === "ObjectMethod") {
        const k = getPropName(prop.key);
        if (k) outSet.add(k);
      } else if (prop.type === "SpreadElement") {
        const arg = unwrapExpr(prop.argument);
        if (arg && arg.type === "Identifier") {
          const keys = objectKeysVars.get(arg.name);
          if (keys) keys.forEach((k) => outSet.add(k));
        }
      }
    }
  }

  function paramNamesOf(fnNode) {
    return (fnNode.params || []).map((rawP, idx) => {
      const p = rawP.type === "TSParameterProperty" ? rawP.parameter : rawP;
      if (p.type === "Identifier") return p.name;
      if (p.type === "AssignmentPattern" && p.left.type === "Identifier") return p.left.name;
      return `arg${idx}`;
    });
  }

  function registerFunction(key, fnNode) {
    if (!key || !fnNode) return;
    functionDefCounts.set(key, (functionDefCounts.get(key) || 0) + 1);
    functions.set(key, {
      name: key,
      params: paramNamesOf(fnNode),
      node: fnNode,
    });
  }

  traverse(ast, {
    Function(path) {
      for (const rawP of path.node.params || []) {
        const p = rawP.type === "TSParameterProperty" ? rawP.parameter : rawP;
        if (p.type === "Identifier") bumpVarDef(p.name);
        else if (p.type === "AssignmentPattern" && p.left.type === "Identifier") bumpVarDef(p.left.name);
      }
    },
    FunctionDeclaration(path) {
      if (path.node.id && path.node.id.name) {
        bumpVarDef(path.node.id.name);
        registerFunction(path.node.id.name, path.node);
      }
    },
    ObjectMethod(path) {
      const mName = getPropName(path.node.key);
      if (!mName) return;
      if (
        path.parentPath &&
        path.parentPath.parent &&
        path.parentPath.parent.type === "VariableDeclarator" &&
        path.parentPath.parent.id.type === "Identifier"
      ) {
        registerFunction(`${path.parentPath.parent.id.name}.${mName}`, path.node);
      } else {
        registerFunction(mName, path.node);
      }
    },
    ClassMethod(path) {
      const mName = getPropName(path.node.key);
      if (!mName) return;
      const cls = path.findParent((p) => p.isClassDeclaration() || p.isClassExpression());
      if (cls && cls.node.id && cls.node.id.name) {
        const fullKey = `${cls.node.id.name}.${mName}`;
        classMethodKeys.add(fullKey);
        registerFunction(fullKey, path.node);
      } else {
        registerFunction(mName, path.node);
      }
    },
    VariableDeclarator(path) {
      const { id } = path.node;
      if (id.type === "Identifier") bumpVarDef(id.name);
      const init = unwrapExpr(path.node.init);
      if (!init) return;

      if (id.type === "Identifier") {
        const name = id.name;
        if (init.type === "StringLiteral") {
          stringVars.set(name, init.value);
          return;
        }
        if (init.type === "TemplateLiteral" || init.type === "BinaryExpression" || init.type === "NewExpression") {
          const ev = evalSimpleExpr(init);
          if (ev && !ev.dynamic) {
            stringVars.set(name, ev.value);
            return;
          }
        }
        if (init.type === "ObjectExpression") {
          objectExprNodes.set(name, init);
          const keySet = new Set();
          const strMap = new Map();
          for (const prop of init.properties) {
            if (prop.type === "ObjectProperty") {
              const k = getPropName(prop.key);
              if (k) {
                keySet.add(k);
                const val = unwrapExpr(prop.value);
                if (val && (val.type === "ArrowFunctionExpression" || val.type === "FunctionExpression")) {
                  registerFunction(`${name}.${k}`, val);
                } else {
                  const ev = evalSimpleExpr(val);
                  if (ev && !ev.dynamic) strMap.set(k, ev.value);
                }
              }
            }
          }
          objectKeysVars.set(name, keySet);
          if (strMap.size > 0) objectVars.set(name, strMap);
          return;
        }
        if (init.type === "NewExpression" && init.callee.type === "Identifier") {
          if (init.callee.name === "FormData") {
            formDataVars.set(name, new Set());
            return;
          }
          if (init.callee.name === "URLSearchParams") {
            const keys = new Set();
            if (init.arguments[0]) {
              const arg0 = unwrapExpr(init.arguments[0]);
              if (arg0 && arg0.type === "ObjectExpression") {
                extractKeysFromObjectExpr(arg0, keys);
              } else if (arg0 && arg0.type === "Identifier") {
                const refKeys = objectKeysVars.get(arg0.name);
                if (refKeys) refKeys.forEach((k) => keys.add(k));
              }
            }
            urlSearchVars.set(name, keys);
            return;
          }
        }
        if (init.type === "Identifier") {
          identAliases.set(name, init.name);
        }
        if (init.type === "CallExpression") {
          const chain = getMemberChain(init.callee);
          if (chain && chain.length === 2 && chain[1] === "create") {
            pendingCreateCalls.push({ varName: name, objName: chain[0], cfgArg: init.arguments[0] });
            if (chain[0] === "axios") {
              let baseURL = "";
              const cfg = unwrapExpr(init.arguments[0]);
              if (cfg && cfg.type === "ObjectExpression") {
                for (const prop of cfg.properties) {
                  if (prop.type === "ObjectProperty" && getPropName(prop.key) === "baseURL") {
                    const ev = evalSimpleExpr(prop.value);
                    if (ev) baseURL = ev.value;
                  }
                }
              }
              axiosInstances.set(name, baseURL);
              return;
            }
          }
        }
        if (init.type === "ArrowFunctionExpression" || init.type === "FunctionExpression") {
          registerFunction(name, init);
        }
      } else if (id.type === "ObjectPattern" && init.type === "Identifier") {
        destructuredPatterns.push({ id, clientName: init.name });
      }
    },
    AssignmentExpression(path) {
      const left = unwrapExpr(path.node.left);
      if (left && left.type === "MemberExpression" && !left.computed) {
        const obj = unwrapExpr(left.object);
        const prop = getPropName(left.property);
        if (obj && obj.type === "Identifier" && prop && AXIOS_SIGNATURE_PROPS.has(prop)) {
          axiosModuleNames.add(obj.name);
          if (!axiosInstances.has(obj.name)) axiosInstances.set(obj.name, "");
        }
      }
    },
    CallExpression(path) {
      const chain = getMemberChain(path.node.callee);
      if (!chain || chain.length !== 2) return;
      const [objName, methodName] = chain;
      if (methodName !== "append" && methodName !== "set") return;
      const arg0 = unwrapExpr(path.node.arguments[0]);
      if (!arg0 || arg0.type !== "StringLiteral") return;
      if (formDataVars.has(objName)) formDataVars.get(objName).add(arg0.value);
      if (urlSearchVars.has(objName)) urlSearchVars.get(objName).add(arg0.value);
    },
  });

  // Resolve minified/aliased bundled axios modules & `.create({ baseURL })` calls
  for (let pass = 0; pass < 4; pass++) {
    let changed = false;
    for (const [dst, src] of identAliases.entries()) {
      if (axiosModuleNames.has(src) && !axiosModuleNames.has(dst)) {
        axiosModuleNames.add(dst);
        changed = true;
      }
      if (axiosInstances.has(src) && !axiosInstances.has(dst)) {
        axiosInstances.set(dst, axiosInstances.get(src) || "");
        changed = true;
      }
    }
    if (!changed) break;
  }

  for (const item of pendingCreateCalls) {
    if (axiosModuleNames.has(item.objName) || axiosInstances.has(item.objName)) {
      let baseURL = "";
      const cfg = unwrapExpr(item.cfgArg);
      if (cfg && cfg.type === "ObjectExpression") {
        for (const prop of cfg.properties) {
          if (prop.type === "ObjectProperty" && getPropName(prop.key) === "baseURL") {
            const ev = evalSimpleExpr(prop.value);
            if (ev) baseURL = ev.value;
          }
        }
      }
      axiosInstances.set(item.varName, baseURL);
    }
  }

  for (const { id, clientName } of destructuredPatterns) {
    if (axiosInstances.has(clientName) || axiosModuleNames.has(clientName)) {
      for (const prop of id.properties) {
        if (prop.type === "ObjectProperty") {
          const key = getPropName(prop.key);
          const local = prop.value.type === "Identifier" ? prop.value.name : key;
          if (key && local && HTTP_METHODS.has(key.toLowerCase())) {
            destructuredClients.set(local, {
              client: clientName,
              method: key.toUpperCase(),
              baseURL: axiosInstances.get(clientName) || "",
            });
          }
        }
      }
    }
  }

  function extractPayloadKeys(rawNode, paramBindings) {
    const bodyFields = new Set();
    const queryFields = new Set();
    const visitedNodes = new Set();
    const visitedIds = new Set();

    function visitPayload(rn, depth = 0) {
      if (depth > 12) return;
      const n = unwrapExpr(rn);
      if (!n || visitedNodes.has(n)) return;
      visitedNodes.add(n);
      if (n.type === "Identifier") {
        if (visitedIds.has(n.name)) return;
        visitedIds.add(n.name);
        if (paramBindings && paramBindings.has(n.name)) {
          visitPayload(paramBindings.get(n.name), depth + 1);
          return;
        }
        // Skip global lookup if identifier is declared multiple times across minified scopes (e.g. `e`, `t`)
        if ((varDefCounts.get(n.name) || 0) <= 1) {
          if (objectKeysVars.has(n.name)) {
            objectKeysVars.get(n.name).forEach((k) => bodyFields.add(k));
          }
          if (formDataVars.has(n.name)) {
            formDataVars.get(n.name).forEach((k) => bodyFields.add(k));
          }
          if (urlSearchVars.has(n.name)) {
            urlSearchVars.get(n.name).forEach((k) => bodyFields.add(k));
          }
        }
        return;
      }
      if (n.type === "ObjectExpression") {
        extractKeysFromObjectExpr(n, bodyFields);
        return;
      }
      if (n.type === "StringLiteral") {
        if (n.value.includes("=")) {
          for (const part of n.value.split("&")) {
            const eq = part.indexOf("=");
            if (eq > 0) bodyFields.add(part.slice(0, eq).trim());
          }
        }
        return;
      }
      if (n.type === "NewExpression" && n.callee.type === "Identifier" && n.callee.name === "URLSearchParams") {
        if (n.arguments[0]) visitPayload(n.arguments[0], depth + 1);
        return;
      }
      if (n.type === "CallExpression") {
        const chain = getMemberChain(n.callee);
        if (chain && chain.join(".") === "JSON.stringify" && n.arguments[0]) {
          visitPayload(n.arguments[0], depth + 1);
        }
      }
    }

    visitPayload(rawNode, 0);
    return { bodyFields, queryFields };
  }

  return {
    stringVars,
    objectVars,
    objectKeysVars,
    objectExprNodes,
    formDataVars,
    urlSearchVars,
    axiosInstances,
    destructuredClients,
    functions,
    functionDefCounts,
    classMethodKeys,
    varDefCounts,
    evalSimpleExpr,
    extractPayloadKeys,
  };
}

function collectSendCallsInSubtree(rootNode, xhrObjName, outSendArgs, depth = 0) {
  if (!rootNode || typeof rootNode !== "object" || depth > 32) return;
  if (rootNode.type === "CallExpression") {
    const sChain = getMemberChain(rootNode.callee);
    if (sChain && sChain.join(".") === `${xhrObjName}.send` && rootNode.arguments[0]) {
      outSendArgs.push(rootNode.arguments[0]);
    }
  }
  for (const key of Object.keys(rootNode)) {
    if (key === "loc" || key === "start" || key === "end") continue;
    const child = rootNode[key];
    if (Array.isArray(child)) {
      for (const el of child) {
        if (el && typeof el.type === "string") collectSendCallsInSubtree(el, xhrObjName, outSendArgs, depth + 1);
      }
    } else if (child && typeof child.type === "string") {
      // Do not descend into nested functions when matching local xhr
      if (!/Function|Method/.test(child.type)) {
        collectSendCallsInSubtree(child, xhrObjName, outSendArgs, depth + 1);
      }
    }
  }
}

function analyzeSinkCall(callNode, tables, paramBindings, enclosingFnBody) {
  const callee = unwrapExpr(callNode.callee);
  const args = callNode.arguments || [];
  const chain = getMemberChain(callee);

  function lookupMemberOnExpr(rawObjNode, propName, visited = new Set(), depth = 0) {
    if (depth > 8 || !propName) return { found: false, definiteMissing: false };
    let objNode = unwrapExpr(rawObjNode);
    const seen = new Set(visited);
    while (objNode && objNode.type === "Identifier") {
      if (seen.has(objNode.name)) return { found: false, definiteMissing: false };
      seen.add(objNode.name);
      if (paramBindings && paramBindings.has(objNode.name)) {
        const bound = paramBindings.get(objNode.name);
        if (bound && bound.resolved) return { found: false, definiteMissing: false };
        objNode = unwrapExpr(bound);
      } else if (tables.objectExprNodes.has(objNode.name) && (tables.varDefCounts.get(objNode.name) || 0) <= 1) {
        objNode = tables.objectExprNodes.get(objNode.name);
      } else {
        return { found: false, definiteMissing: false };
      }
    }
    if (!objNode || objNode.type !== "ObjectExpression") {
      return { found: false, definiteMissing: false };
    }
    let hasOpaqueSpread = false;
    for (const prop of objNode.properties) {
      if (prop.type === "ObjectProperty") {
        const k = getPropName(prop.key);
        if (k === propName) return { found: true, valueNode: prop.value, definiteMissing: false };
      } else if (prop.type === "SpreadElement") {
        const sub = lookupMemberOnExpr(prop.argument, propName, seen, depth + 1);
        if (sub.found) return sub;
        if (!sub.definiteMissing) hasOpaqueSpread = true;
      }
    }
    return { found: false, definiteMissing: !hasOpaqueSpread };
  }

  function isNullishNode(rawNode) {
    const n = unwrapExpr(rawNode);
    if (!n) return false;
    if (n.type === "NullLiteral") return true;
    if (n.type === "Identifier" && n.name === "undefined") return true;
    if (n.type === "UnaryExpression" && n.operator === "void") return true;
    return false;
  }

  function evalMissingCheck(rawTestNode, visited, depth) {
    const t = unwrapExpr(rawTestNode);
    if (!t) return null;
    if (t.type === "BinaryExpression" && (t.operator === "===" || t.operator === "==" || t.operator === "!==" || t.operator === "!=")) {
      let targetExpr = null;
      if (isNullishNode(t.right)) targetExpr = unwrapExpr(t.left);
      else if (isNullishNode(t.left)) targetExpr = unwrapExpr(t.right);
      if (targetExpr && targetExpr.type === "MemberExpression" && !targetExpr.computed) {
        const propName = getPropName(targetExpr.property);
        const lu = lookupMemberOnExpr(targetExpr.object, propName, visited, depth + 1);
        const wantMissing = t.operator === "===" || t.operator === "==";
        if (lu.found) return !wantMissing;
        if (lu.definiteMissing) return wantMissing;
      }
    } else if (t.type === "UnaryExpression" && t.operator === "!") {
      const inner = unwrapExpr(t.argument);
      if (inner && inner.type === "MemberExpression" && !inner.computed) {
        const lu = lookupMemberOnExpr(inner.object, getPropName(inner.property), visited, depth + 1);
        if (lu.found) return false;
        if (lu.definiteMissing) return true;
      }
    }
    return null;
  }

  function resolveExpr(rawNode, visited = new Set(), depth = 0) {
    if (depth > 12) return null;
    const node = unwrapExpr(rawNode);
    if (!node) return null;
    if (node.type === "Identifier" && paramBindings && paramBindings.has(node.name)) {
      if (visited.has(node.name)) return null;
      const nextVisited = new Set(visited);
      nextVisited.add(node.name);
      const bound = paramBindings.get(node.name);
      if (bound && bound.resolved) return bound.resolved;
      return resolveExpr(bound, nextVisited, depth + 1);
    }
    if (node.type === "MemberExpression" && !node.computed) {
      const propName = getPropName(node.property);
      const lu = lookupMemberOnExpr(node.object, propName, visited, depth + 1);
      if (lu.found) {
        return resolveExpr(lu.valueNode, visited, depth + 1);
      }
    }
    if (node.type === "ConditionalExpression") {
      const missingState = evalMissingCheck(node.test, visited, depth + 1);
      if (missingState === true) return resolveExpr(node.consequent, visited, depth + 1);
      if (missingState === false) return resolveExpr(node.alternate, visited, depth + 1);
      // Wait: for `e.method ? e.method : "get"`, missingState===true means missing so branch is alternate
      const tU = unwrapExpr(node.test);
      if (tU && tU.type === "MemberExpression" && !tU.computed) {
        const lu = lookupMemberOnExpr(tU.object, getPropName(tU.property), visited, depth + 1);
        if (lu.found) return resolveExpr(node.consequent, visited, depth + 1);
        if (lu.definiteMissing) return resolveExpr(node.alternate, visited, depth + 1);
      }
    }
    if (node.type === "LogicalExpression" && (node.operator === "||" || node.operator === "??")) {
      const l = resolveExpr(node.left, visited, depth + 1);
      if (l && l.value) return l;
      return resolveExpr(node.right, visited, depth + 1);
    }
    if (node.type === "NewExpression" && node.callee.type === "Identifier" && node.callee.name === "URL") {
      const pEv = resolveExpr(node.arguments[0], visited, depth + 1);
      const bEv = resolveExpr(node.arguments[1], visited, depth + 1);
      if (pEv && bEv && !bEv.dynamic) {
        return { value: joinUrlWithBase(pEv.value, bEv.value), dynamic: pEv.dynamic };
      }
    }
    if (node.type === "TemplateLiteral") {
      let out = "";
      let dynamic = false;
      for (let i = 0; i < node.quasis.length; i++) {
        out += node.quasis[i].value.cooked ?? node.quasis[i].value.raw ?? "";
        if (i < node.expressions.length) {
          const inner = resolveExpr(node.expressions[i], visited, depth + 1);
          if (inner && !inner.dynamic) {
            out += inner.value;
          } else {
            dynamic = true;
            const expr = unwrapExpr(node.expressions[i]);
            const hint = expr && expr.type === "Identifier" ? expr.name : "param";
            out += `\${${hint}}`;
          }
        }
      }
      return { value: out, dynamic };
    }
    if (node.type === "BinaryExpression" && node.operator === "+") {
      const l = resolveExpr(node.left, visited, depth + 1);
      const r = resolveExpr(node.right, visited, depth + 1);
      if (l && r) return { value: l.value + r.value, dynamic: l.dynamic || r.dynamic };
      if (l && !r) {
        const rightU = unwrapExpr(node.right);
        const hint = rightU && rightU.type === "Identifier" ? rightU.name : "param";
        return { value: l.value + `\${${hint}}`, dynamic: true };
      }
      if (!l && r) {
        const leftU = unwrapExpr(node.left);
        const hint = leftU && leftU.type === "Identifier" ? leftU.name : "param";
        return { value: `\${${hint}}` + r.value, dynamic: true };
      }
    }
    return tables.evalSimpleExpr(node);
  }

  function extractFromOptionsObject(rawOptsNode) {
    let method = null;
    let urlExpr = null;
    let baseURL = "";
    const fields = new Set();
    const queryFields = new Set();

    let targetObj = unwrapExpr(rawOptsNode);
    const seenOptsIds = new Set();
    for (let step = 0; step < 8 && targetObj && targetObj.type === "Identifier"; step++) {
      if (seenOptsIds.has(targetObj.name)) break;
      seenOptsIds.add(targetObj.name);
      if (paramBindings && paramBindings.has(targetObj.name)) {
        targetObj = unwrapExpr(paramBindings.get(targetObj.name));
      } else if (tables.objectExprNodes.has(targetObj.name) && (tables.varDefCounts.get(targetObj.name) || 0) <= 1) {
        targetObj = tables.objectExprNodes.get(targetObj.name);
      } else {
        break;
      }
    }

    if (!targetObj || targetObj.type !== "ObjectExpression") {
      return { method, urlExpr, baseURL, fields, queryFields };
    }

    for (const prop of targetObj.properties) {
      if (prop.type !== "ObjectProperty") continue;
      const key = getPropName(prop.key);
      if (!key) continue;
      const kl = key.toLowerCase();
      if (kl === "method" || kl === "type") {
        const ev = resolveExpr(prop.value);
        if (ev && !ev.dynamic) method = ev.value.toUpperCase();
      } else if (kl === "url") {
        urlExpr = prop.value;
      } else if (kl === "baseurl") {
        const ev = resolveExpr(prop.value);
        if (ev && !ev.dynamic) baseURL = ev.value;
      } else if (kl === "body" || kl === "data") {
        const res = tables.extractPayloadKeys(prop.value, paramBindings);
        res.bodyFields.forEach((f) => fields.add(f));
      } else if (kl === "params") {
        const res = tables.extractPayloadKeys(prop.value, paramBindings);
        res.bodyFields.forEach((f) => queryFields.add(f));
      }
    }
    return { method, urlExpr, baseURL, fields, queryFields };
  }

  // 1) fetch(url, opts) or fetch(new Request(url, opts))
  if (callee.type === "Identifier" && callee.name === "fetch") {
    let targetArg = unwrapExpr(args[0]);
    let optsArg = args[1];
    if (
      targetArg &&
      targetArg.type === "NewExpression" &&
      targetArg.callee.type === "Identifier" &&
      targetArg.callee.name === "Request"
    ) {
      optsArg = targetArg.arguments[1] || optsArg;
      targetArg = targetArg.arguments[0];
    }
    const resolved = resolveExpr(targetArg);
    const opts = extractFromOptionsObject(optsArg);
    return {
      isSink: true,
      calleeName: "fetch",
      resolved,
      targetArg,
      method: opts.method || "GET",
      baseURL: opts.baseURL,
      fields: opts.fields,
      queryFields: opts.queryFields,
      payloadArg: null,
    };
  }

  // 2) axios(cfg) or axios(url, cfg)
  if (callee.type === "Identifier" && (callee.name === "axios" || tables.axiosInstances.has(callee.name))) {
    const base = tables.axiosInstances.get(callee.name) || "";
    const firstArg = unwrapExpr(args[0]);
    const cfgOpts = extractFromOptionsObject(firstArg);
    if (cfgOpts.urlExpr) {
      return {
        isSink: true,
        calleeName: callee.name,
        resolved: resolveExpr(cfgOpts.urlExpr),
        targetArg: cfgOpts.urlExpr,
        method: cfgOpts.method || "GET",
        baseURL: cfgOpts.baseURL || base,
        fields: cfgOpts.fields,
        queryFields: cfgOpts.queryFields,
        payloadArg: null,
      };
    }
    const opts = extractFromOptionsObject(args[1]);
    return {
      isSink: true,
      calleeName: callee.name,
      resolved: resolveExpr(args[0]),
      targetArg: args[0],
      method: opts.method || "GET",
      baseURL: opts.baseURL || base,
      fields: opts.fields,
      queryFields: opts.queryFields,
      payloadArg: null,
    };
  }

  // 3) destructured client method: post(url, data, cfg)
  if (callee.type === "Identifier" && tables.destructuredClients.has(callee.name)) {
    const info = tables.destructuredClients.get(callee.name);
    const hasBody = info.method === "POST" || info.method === "PUT" || info.method === "PATCH";
    const fields = new Set();
    const queryFields = new Set();
    const payloadArg = hasBody ? args[1] : null;
    if (hasBody && args[1]) {
      tables.extractPayloadKeys(args[1], paramBindings).bodyFields.forEach((f) => fields.add(f));
    }
    const cfgIdx = hasBody ? 2 : 1;
    const opts = extractFromOptionsObject(args[cfgIdx]);
    opts.fields.forEach((f) => fields.add(f));
    opts.queryFields.forEach((f) => queryFields.add(f));
    return {
      isSink: true,
      calleeName: `${info.client}.${info.method.toLowerCase()}`,
      resolved: resolveExpr(args[0]),
      targetArg: args[0],
      method: info.method,
      baseURL: opts.baseURL || info.baseURL,
      fields,
      queryFields,
      payloadArg,
    };
  }

  // 4) Member chains: axios.post / apiClient.get / $.ajax / $.post / xhr.open / navigator.sendBeacon
  if (chain && chain.length >= 2) {
    const tail = chain[chain.length - 1];
    const tailLower = tail.toLowerCase();
    const root = chain[0];

    if (
      (root === "axios" ||
        tables.axiosInstances.has(root) ||
        chain.join(".") === "this.http" ||
        chain.join(".") === "this.axios" ||
        tailLower === "request") &&
      (HTTP_METHODS.has(tailLower) || tailLower === "request")
    ) {
      const base = tables.axiosInstances.get(root) || "";
      const a0 = unwrapExpr(args[0]);
      if (
        tailLower === "request" &&
        ((a0 && a0.type === "ObjectExpression") ||
          (a0 && a0.type === "Identifier" && tables.objectExprNodes.has(a0.name)))
      ) {
        const opts = extractFromOptionsObject(a0);
        return {
          isSink: true,
          calleeName: chain.join("."),
          resolved: resolveExpr(opts.urlExpr),
          targetArg: opts.urlExpr,
          method: opts.method || "GET",
          baseURL: opts.baseURL || base,
          fields: opts.fields,
          queryFields: opts.queryFields,
          payloadArg: null,
        };
      }
      const method = HTTP_METHODS.has(tailLower) ? tailLower.toUpperCase() : "GET";
      const hasBody = method === "POST" || method === "PUT" || method === "PATCH";
      const fields = new Set();
      const queryFields = new Set();
      const payloadArg = hasBody ? args[1] : null;
      if (hasBody && args[1]) {
        tables.extractPayloadKeys(args[1], paramBindings).bodyFields.forEach((f) => fields.add(f));
      }
      const cfgIdx = hasBody ? 2 : 1;
      const opts = extractFromOptionsObject(args[cfgIdx]);
      opts.fields.forEach((f) => fields.add(f));
      opts.queryFields.forEach((f) => queryFields.add(f));
      return {
        isSink: true,
        calleeName: chain.join("."),
        resolved: resolveExpr(args[0]),
        targetArg: args[0],
        method,
        baseURL: opts.baseURL || base,
        fields,
        queryFields,
        payloadArg,
      };
    }

    if (root === "$" || root === "jQuery") {
      if (tailLower === "ajax") {
        const a0 = unwrapExpr(args[0]);
        if (
          (a0 && a0.type === "ObjectExpression") ||
          (a0 && a0.type === "Identifier" && tables.objectExprNodes.has(a0.name))
        ) {
          const opts = extractFromOptionsObject(a0);
          const method = opts.method || "GET";
          return {
            isSink: true,
            calleeName: chain.join("."),
            resolved: resolveExpr(opts.urlExpr),
            targetArg: opts.urlExpr,
            method,
            baseURL: opts.baseURL,
            fields: method === "GET" ? new Set() : opts.fields,
            queryFields: method === "GET" ? opts.fields : opts.queryFields,
            payloadArg: null,
          };
        }
        const opts = extractFromOptionsObject(args[1]);
        const method = opts.method || "GET";
        return {
          isSink: true,
          calleeName: chain.join("."),
          resolved: resolveExpr(args[0]),
          targetArg: args[0],
          method,
          baseURL: opts.baseURL,
          fields: method === "GET" ? new Set() : opts.fields,
          queryFields: method === "GET" ? opts.fields : opts.queryFields,
          payloadArg: null,
        };
      }
      if (tailLower === "post" || tailLower === "get" || tailLower === "getjson") {
        const method = tailLower === "post" ? "POST" : "GET";
        const fields = new Set();
        const queryFields = new Set();
        let payloadArg = null;
        if (args[1]) {
          const res = tables.extractPayloadKeys(args[1], paramBindings);
          if (method === "POST") {
            payloadArg = args[1];
            res.bodyFields.forEach((f) => fields.add(f));
          } else {
            res.bodyFields.forEach((f) => queryFields.add(f));
          }
        }
        return {
          isSink: true,
          calleeName: chain.join("."),
          resolved: resolveExpr(args[0]),
          targetArg: args[0],
          method,
          baseURL: "",
          fields,
          queryFields,
          payloadArg,
        };
      }
    }

    if (tailLower === "open" && args.length >= 2) {
      const mRes = resolveExpr(args[0]);
      const uRes = resolveExpr(args[1]);
      if (mRes && !mRes.dynamic && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i.test(mRes.value)) {
        const method = mRes.value.toUpperCase();
        const fields = new Set();
        const xhrObjName = chain.slice(0, -1).join(".");
        const sendArgs = [];
        collectSendCallsInSubtree(enclosingFnBody, xhrObjName, sendArgs);
        for (const sArg of sendArgs) {
          tables.extractPayloadKeys(sArg, paramBindings).bodyFields.forEach((f) => fields.add(f));
        }
        return {
          isSink: true,
          calleeName: `${xhrObjName}.open`,
          resolved: uRes,
          targetArg: args[1],
          method,
          baseURL: "",
          fields,
          queryFields: new Set(),
          payloadArg: null,
        };
      }
    }

    if (chain.join(".") === "navigator.sendBeacon") {
      const fields = new Set();
      if (args[1]) {
        tables.extractPayloadKeys(args[1], paramBindings).bodyFields.forEach((f) => fields.add(f));
      }
      return {
        isSink: true,
        calleeName: "navigator.sendBeacon",
        resolved: resolveExpr(args[0]),
        targetArg: args[0],
        method: "POST",
        baseURL: "",
        fields,
        queryFields: new Set(),
        payloadArg: args[1] || null,
      };
    }
  }

  // 5) Config-object HTTP helper call with explicit `baseURL` + `url` (e.g. bundled Vite/Webpack axios)
  if (args.length >= 1) {
    const cfgOpts = extractFromOptionsObject(args[0]);
    if (cfgOpts.urlExpr && cfgOpts.baseURL && /^(?:https?:\/\/|\/)/i.test(cfgOpts.baseURL)) {
      return {
        isSink: true,
        calleeName: chain ? chain.join(".") : callee.name || "httpClient",
        resolved: resolveExpr(cfgOpts.urlExpr),
        targetArg: cfgOpts.urlExpr,
        method: cfgOpts.method || "GET",
        baseURL: cfgOpts.baseURL,
        fields: cfgOpts.fields,
        queryFields: cfgOpts.queryFields,
        payloadArg: null,
      };
    }
  }

  return { isSink: false };
}

function functionKeyForFnPath(fnPath) {
  if (!fnPath) return null;
  const n = fnPath.node;
  if (n.type === "FunctionDeclaration" && n.id && n.id.name) return n.id.name;
  if (n.type === "ObjectMethod") {
    const mName = getPropName(n.key);
    if (
      fnPath.parentPath &&
      fnPath.parentPath.parent &&
      fnPath.parentPath.parent.type === "VariableDeclarator" &&
      fnPath.parentPath.parent.id.type === "Identifier"
    ) {
      return `${fnPath.parentPath.parent.id.name}.${mName}`;
    }
    return mName;
  }
  if (n.type === "ClassMethod") {
    const mName = getPropName(n.key);
    const cls = fnPath.findParent((p) => p.isClassDeclaration() || p.isClassExpression());
    if (cls && cls.node.id && cls.node.id.name) return `${cls.node.id.name}.${mName}`;
    return mName;
  }
  if (fnPath.parent && fnPath.parent.type === "VariableDeclarator" && fnPath.parent.id.type === "Identifier") {
    return fnPath.parent.id.name;
  }
  if (fnPath.parent && fnPath.parent.type === "ObjectProperty") {
    const mName = getPropName(fnPath.parent.key);
    if (
      fnPath.parentPath &&
      fnPath.parentPath.parentPath &&
      fnPath.parentPath.parentPath.parent &&
      fnPath.parentPath.parentPath.parent.type === "VariableDeclarator" &&
      fnPath.parentPath.parentPath.parent.id.type === "Identifier"
    ) {
      return `${fnPath.parentPath.parentPath.parent.id.name}.${mName}`;
    }
    return mName;
  }
  return null;
}

function enclosingNamedFunction(path) {
  let fnPath = path.getFunctionParent();
  while (fnPath) {
    const k = functionKeyForFnPath(fnPath);
    if (k) return { key: k, fnPath };
    fnPath = fnPath.getFunctionParent();
  }
  return { key: null, fnPath: null };
}

function enclosingFunctionKey(path) {
  return enclosingNamedFunction(path).key;
}

function analyzeJs(input) {
  const code = typeof input.code === "string" ? input.code : "";
  const maxStringRefs = typeof input.maxStringRefs === "number" ? input.maxStringRefs : 300;
  const ast = parseSource(code);
  const tables = collectSymbolTables(ast);

  const refs = [];
  const refsByKey = new Map();
  const sinkStringOffsets = new Set();
  const strings = [];
  const seenStrings = new Set();
  const sastHints = [];
  const seenSastKeys = new Set();
  const MAX_SAST_HINTS = 200;
  let limited = false;
  let totalStringCandidates = 0;

  const TOKEN_KEY_RE = /(?:token|jwt|auth|access|refresh|session|secret|apikey|api_key|credential|password)/i;
  const REDIRECT_SOURCE_RE = /(?:location\.search|location\.hash|URLSearchParams|getParam|redirect|nextUrl|returnUrl|return_url|callbackUrl)/i;

  function addSastHint(node, ruleId, severity, title, detail) {
    if (sastHints.length >= MAX_SAST_HINTS || !node) return;
    const loc = locFromNode(node, code);
    const key = `${ruleId}@${loc.start_offset}`;
    if (seenSastKeys.has(key)) return;
    seenSastKeys.add(key);
    sastHints.push({
      category: "sast",
      rule_id: ruleId,
      severity,
      title,
      detail,
      ...loc,
    });
  }

  function isPureLiteral(rawNode) {
    const n = unwrapExpr(rawNode);
    if (!n) return false;
    return n.type === "StringLiteral" || n.type === "NumericLiteral" || n.type === "NullLiteral" || n.type === "BooleanLiteral";
  }

  function handlerChecksOrigin(fnNode) {
    if (!fnNode || typeof fnNode.start !== "number" || typeof fnNode.end !== "number") return false;
    const src = code.slice(fnNode.start, Math.min(fnNode.end, fnNode.start + 4000));
    return /\.origin\b|\borigin\s*[!=]==?/.test(src);
  }

  function markTargetStrings(rawNode) {
    const node = unwrapExpr(rawNode);
    if (!node) return;
    if (node.type === "StringLiteral" && typeof node.start === "number") {
      sinkStringOffsets.add(node.start);
    } else if (node.type === "BinaryExpression" && node.operator === "+") {
      markTargetStrings(node.left);
      markTargetStrings(node.right);
    }
  }

  const directSinks = [];
  const callSitesByCallee = new Map();

  traverse(ast, {
    CallExpression(path) {
      const enc = enclosingNamedFunction(path);
      const parentFnName = enc.key;
      const scopeRoot = enc.fnPath ? enc.fnPath.node.body : ast.program;

      const sink = analyzeSinkCall(path.node, tables, null, scopeRoot);
      if (sink.isSink) {
        markTargetStrings(sink.targetArg);
        directSinks.push({
          callNode: path.node,
          parentFnName,
          scopeRoot,
          sink,
        });
      }

      // Register call sites for both direct identifiers (foo()) and member methods (userApi.getProfile() / svc.cancel())
      const callee = unwrapExpr(path.node.callee);
      const candidateKeys = [];
      if (callee && callee.type === "Identifier" && tables.functions.has(callee.name)) {
        candidateKeys.push(callee.name);
      } else if (callee && callee.type === "MemberExpression" && !callee.computed) {
        const chain = getMemberChain(callee);
        if (chain && chain.length >= 2) {
          const full = chain.join(".");
          const tail = chain[chain.length - 1];
          const isGeneric = GENERIC_METHOD_NAMES.has(tail.toLowerCase());
          if (tables.functions.has(full)) {
            candidateKeys.push(full);
          } else if (!isGeneric && tables.functions.has(tail) && (tables.functionDefCounts.get(tail) || 0) <= 1) {
            candidateKeys.push(tail);
          } else if (!isGeneric) {
            // Match ClassName.method via suffix only for explicit non-generic class methods (`svc.cancel()`)
            for (const fnKey of tables.classMethodKeys) {
              if (fnKey.endsWith(`.${tail}`)) {
                candidateKeys.push(fnKey);
              }
            }
          }
        }
      }
      for (const ck of candidateKeys) {
        if (!callSitesByCallee.has(ck)) callSitesByCallee.set(ck, []);
        callSitesByCallee.get(ck).push({
          callNode: path.node,
          parentFnName,
          scopeRoot,
        });
      }

      // Passive DOM SAST hint collection on CallExpressions
      const callArgs = path.node.arguments || [];
      if (callee && callee.type === "Identifier") {
        if (callee.name === "eval" && callArgs[0] && !isPureLiteral(callArgs[0])) {
          addSastHint(path.node, "code_eval_sink", "high", "동적 eval() 실행", "외부 입력이 eval()로 전달되면 임의 JS 실행(XSS)이 발생할 수 있습니다.");
        } else if ((callee.name === "setTimeout" || callee.name === "setInterval") && callArgs[0]) {
          const a0 = unwrapExpr(callArgs[0]);
          if (a0 && (a0.type === "TemplateLiteral" || a0.type === "BinaryExpression")) {
            addSastHint(path.node, "code_eval_sink", "medium", `동적 ${callee.name}() 문자열 실행`, "문자열 기반 타이머 호출은 코드 인젝션 위험이 있습니다.");
          }
        } else if (callee.name === "addEventListener" && callArgs[0] && unwrapExpr(callArgs[0]).value === "message") {
          const fnArg = unwrapExpr(callArgs[1]);
          const hasCheck = handlerChecksOrigin(fnArg);
          addSastHint(
            path.node,
            hasCheck ? "postmessage_listener" : "postmessage_no_origin_check",
            hasCheck ? "low" : "high",
            hasCheck ? "postMessage 리스너 발견 (origin 검증 확인됨)" : "postMessage 리스너에 event.origin 검증 누락 의심",
            "메시지 핸들러에서 event.origin을 엄격히 화이트리스트 검증하는지 확인하세요."
          );
        }
      } else if (callee && callee.type === "MemberExpression" && !callee.computed) {
        const mChain = getMemberChain(callee);
        const tailProp = getPropName(callee.property);
        if (mChain) {
          const fullChain = mChain.join(".");
          if ((fullChain === "document.write" || fullChain === "document.writeln" || tailProp === "insertAdjacentHTML") && callArgs.length > 0) {
            const targetArg = tailProp === "insertAdjacentHTML" ? callArgs[1] : callArgs[0];
            if (targetArg && !isPureLiteral(targetArg)) {
              addSastHint(path.node, "dom_xss_sink", "high", `DOM XSS 싱크: ${fullChain}()`, "HTML 문자열을 DOM에 직접 삽입하고 있습니다.");
            }
          } else if (fullChain.endsWith("addEventListener") && callArgs[0] && unwrapExpr(callArgs[0]).value === "message") {
            const fnArg = unwrapExpr(callArgs[1]);
            const hasCheck = handlerChecksOrigin(fnArg);
            addSastHint(
              path.node,
              hasCheck ? "postmessage_listener" : "postmessage_no_origin_check",
              hasCheck ? "low" : "high",
              hasCheck ? "postMessage 리스너 발견 (origin 검증 확인됨)" : "postMessage 리스너에 event.origin 검증 누락 의심",
              "메시지 핸들러에서 event.origin 화이트리스트 검증 여부를 점검하세요."
            );
          } else if (tailProp === "postMessage" && callArgs[1]) {
            const targetOrig = unwrapExpr(callArgs[1]);
            if (targetOrig && targetOrig.type === "StringLiteral" && targetOrig.value === "*") {
              addSastHint(path.node, "postmessage_wildcard_target", "medium", 'postMessage(..., "*") 와일드카드 전송', "민감 데이터가 임의의 수신 창으로 노출될 수 있습니다.");
            }
          } else if ((fullChain === "location.assign" || fullChain === "location.replace" || fullChain === "window.location.assign" || fullChain === "window.location.replace" || fullChain === "window.open") && callArgs[0] && !isPureLiteral(callArgs[0])) {
            const snip = makeSnippet(code, callArgs[0]);
            const sev = REDIRECT_SOURCE_RE.test(snip) ? "high" : "medium";
            addSastHint(path.node, "open_redirect_sink", sev, `동적 내비게이션/리다이렉트: ${fullChain}()`, "URL 파라미터나 사용자 입력이 목적지 URL로 전달되면 Open Redirect가 발생할 수 있습니다.");
          } else if ((fullChain === "localStorage.setItem" || fullChain === "sessionStorage.setItem") && callArgs[0]) {
            const kNode = unwrapExpr(callArgs[0]);
            if (kNode && kNode.type === "StringLiteral" && TOKEN_KEY_RE.test(kNode.value)) {
              addSastHint(path.node, "token_storage", "medium", `브라우저 스토리지 인증/토큰 저장: ${fullChain}("${kNode.value}")`, "XSS 발생 시 localStorage/sessionStorage에 저장된 토큰이 탈취될 수 있습니다.");
            }
          } else if (tailProp === "html" && callArgs[0] && !isPureLiteral(callArgs[0]) && callee.object && callee.object.type === "CallExpression" && callee.object.callee && callee.object.callee.name === "$") {
            addSastHint(path.node, "dom_xss_sink", "medium", "jQuery .html() 동적 DOM 삽입", "사용자 입력이 $(...).html()에 전달되면 DOM XSS가 발생할 수 있습니다.");
          }
        }
      }
    },
    AssignmentExpression(path) {
      const left = unwrapExpr(path.node.left);
      const right = unwrapExpr(path.node.right);
      if (!left || !right) return;
      if (left.type === "MemberExpression") {
        const prop = getPropName(left.property);
        const chain = getMemberChain(left);
        if ((prop === "innerHTML" || prop === "outerHTML") && !isPureLiteral(right)) {
          const rhsSnip = makeSnippet(code, right);
          const isCssTemplate = /^\s*`?\s*(?:@keyframes|@media|@font-face|:root\s*\{)/i.test(rhsSnip);
          addSastHint(
            path.node,
            isCssTemplate ? "dom_xss_sink_css" : "dom_xss_sink",
            isCssTemplate ? "low" : "high",
            isCssTemplate ? `CSS 스타일 동적 .${prop} 대입` : `DOM XSS 싱크: .${prop} 동적 대입`,
            isCssTemplate
              ? "스타일 문자열 동적 삽입입니다. 사용자 입력이 포함되지 않는지 확인하세요."
              : "신뢰할 수 없는 데이터가 innerHTML/outerHTML에 대입되면 DOM XSS가 발생할 수 있습니다."
          );
        } else if (chain) {
          const full = chain.join(".");
          if (full === "document.cookie" && !isPureLiteral(right)) {
            addSastHint(path.node, "dom_cookie_write", "medium", "클라이언트 JS document.cookie 쓰기", "JS에서 쿠키를 설정하면 HttpOnly 플래그를 부여할 수 없으며, 입력 검증 누락 시 쿠키 인젝션 위험이 있습니다.");
          } else if (full === "document.domain") {
            addSastHint(path.node, "dom_domain_relax", "medium", "document.domain SOP 완화 설정", "서브도메인 간 동일 출처 정책(SOP) 경계가 약화됩니다.");
          } else if ((full === "location.href" || full === "window.location.href" || full === "document.location.href" || full === "window.location" || full === "document.location") && !isPureLiteral(right)) {
            const snip = makeSnippet(code, right);
            const sev = REDIRECT_SOURCE_RE.test(snip) ? "high" : "medium";
            addSastHint(path.node, "open_redirect_sink", sev, `동적 리다이렉트 대입: ${full}`, "외부 입력이 location 대입으로 흐르면 Open Redirect / javascript: XSS 위험이 있습니다.");
          } else if (full === "window.onmessage" || full === "onmessage") {
            const hasCheck = handlerChecksOrigin(right);
            addSastHint(
              path.node,
              hasCheck ? "postmessage_listener" : "postmessage_no_origin_check",
              hasCheck ? "low" : "high",
              hasCheck ? "onmessage 핸들러 발견" : "window.onmessage에 event.origin 검증 누락 의심",
              "event.origin 검증 여부를 점검하세요."
            );
          } else if ((chain[0] === "localStorage" || chain[0] === "sessionStorage") && prop && TOKEN_KEY_RE.test(prop)) {
            addSastHint(path.node, "token_storage", "medium", `브라우저 스토리지 토큰 대입: ${full}`, "XSS 발생 시 스토리지에 저장된 토큰이 탈취될 수 있습니다.");
          }
        }
      } else if (left.type === "Identifier" && left.name === "location" && !isPureLiteral(right)) {
        const snip = makeSnippet(code, right);
        const sev = REDIRECT_SOURCE_RE.test(snip) ? "high" : "medium";
        addSastHint(path.node, "open_redirect_sink", sev, "동적 location 대입", "Open Redirect 가능성을 점검하세요.");
      }
    },
    NewExpression(path) {
      const c = unwrapExpr(path.node.callee);
      if (c && c.type === "Identifier" && c.name === "Function") {
        addSastHint(path.node, "code_eval_sink", "high", "동적 new Function() 생성", "문자열을 코드로 컴파일하는 싱크입니다.");
      }
    },
    JSXAttribute(path) {
      const nameNode = path.node.name;
      if (nameNode && (nameNode.name === "dangerouslySetInnerHTML" || nameNode.name === "v-html")) {
        addSastHint(path.node, "dom_xss_sink", "high", `프레임워크 원시 HTML 바인딩: ${nameNode.name}`, "신뢰할 수 없는 HTML 렌더링 시 DOM XSS가 발생할 수 있습니다.");
      }
    },
    ObjectProperty(path) {
      const k = getPropName(path.node.key);
      if (k === "dangerouslySetInnerHTML") {
        addSastHint(path.node, "dom_xss_sink", "high", "React dangerouslySetInnerHTML 사용", "트랜스파일된 JSX에서 원시 HTML 삽입 지점이 발견되었습니다.");
      }
    },
    StringLiteral(path) {
      if (typeof path.node.start === "number" && sinkStringOffsets.has(path.node.start)) {
        return;
      }
      const val = path.node.value;
      if (!looksLikeEndpointString(val)) return;
      if (
        path.parent &&
        (path.parent.type === "ImportDeclaration" ||
          (path.parent.type === "CallExpression" &&
            path.parent.callee.type === "Identifier" &&
            path.parent.callee.name === "require"))
      ) {
        return;
      }
      totalStringCandidates += 1;
      if (strings.length >= maxStringRefs) {
        limited = true;
        return;
      }
      const loc = locFromNode(path.node, code);
      const key = `${val}@${loc.line}:${loc.col}`;
      if (seenStrings.has(key)) return;
      seenStrings.add(key);
      strings.push({
        ref_kind: "STRING",
        method: "GET",
        raw_target: val,
        base_url: "",
        fields: [],
        query_fields: parseQueryKeys(val),
        callee: "",
        confidence: "low",
        ...loc,
      });
    },
  });

  function emitSinkRef(sinkInfo, nodeForLoc, callerFields = [], confidence = "high") {
    if (!sinkInfo.resolved || !sinkInfo.resolved.value) return null;
    const rawTarget = sinkInfo.resolved.value.trim();
    if (!rawTarget || rawTarget.startsWith("${")) {
      if (!sinkInfo.baseURL) return null;
    }
    const kind = sinkInfo.resolved.dynamic ? "TEMPLATE" : "CALL";
    const loc = locFromNode(nodeForLoc, code);
    const fields = new Set([...sinkInfo.fields, ...callerFields]);
    const qFields = new Set([...sinkInfo.queryFields, ...parseQueryKeys(rawTarget)]);
    const dedupe = `${kind}|${sinkInfo.method}|${sinkInfo.baseURL}|${rawTarget}|${loc.line}:${loc.col}`;
    if (refsByKey.has(dedupe)) {
      const existing = refsByKey.get(dedupe);
      existing.fields = Array.from(new Set([...existing.fields, ...fields])).sort();
      existing.query_fields = Array.from(new Set([...existing.query_fields, ...qFields])).sort();
      return existing;
    }
    const entry = {
      ref_kind: kind,
      method: sinkInfo.method,
      raw_target: rawTarget,
      base_url: sinkInfo.baseURL || "",
      fields: Array.from(fields).sort(),
      query_fields: Array.from(qFields).sort(),
      callee: sinkInfo.calleeName,
      confidence,
      ...loc,
    };
    refsByKey.set(dedupe, entry);
    refs.push(entry);
    return entry;
  }

  const wrapperInfos = new Map();
  for (const item of directSinks) {
    const { sink, callNode, parentFnName, scopeRoot } = item;
    let directRef = null;
    if (sink.resolved && sink.resolved.value && !sink.resolved.value.startsWith("${")) {
      directRef = emitSinkRef(sink, callNode, [], "high");
    }
    if (parentFnName && tables.functions.has(parentFnName)) {
      const fnDef = tables.functions.get(parentFnName);
      if (!wrapperInfos.has(parentFnName)) wrapperInfos.set(parentFnName, []);
      wrapperInfos.get(parentFnName).push({
        fnDef,
        sinkCallNode: callNode,
        scopeRoot,
        sink,
        directRef,
      });
    }
  }

  const MAX_HOPS = 6;
  const MAX_BFS_TASKS = 8000;
  let bfsTasksProcessed = 0;
  const propagatedCallers = new Set();
  let frontier = [];

  function extractWrapperArgFields(rawArgNode, bindings) {
    const node = unwrapExpr(rawArgNode);
    if (!node) return [];
    if (node.type === "ObjectExpression") {
      const hasUrlProp = node.properties.some(
        (p) => p.type === "ObjectProperty" && String(getPropName(p.key) || "").toLowerCase() === "url"
      );
      if (hasUrlProp) {
        const out = new Set();
        for (const prop of node.properties) {
          if (prop.type !== "ObjectProperty") continue;
          const kl = String(getPropName(prop.key) || "").toLowerCase();
          if (kl === "params" || kl === "data" || kl === "body") {
            tables.extractPayloadKeys(prop.value, bindings).bodyFields.forEach((f) => out.add(f));
          } else if (!WRAPPER_CONFIG_KEYS.has(kl)) {
            const k = getPropName(prop.key);
            if (k) out.add(k);
          }
        }
        return Array.from(out);
      }
    }
    return Array.from(tables.extractPayloadKeys(node, bindings).bodyFields);
  }

  function isSafeWrapperFn(fnName, fnDef) {
    if (!fnName || !fnDef) return false;
    if ((fnDef.params || []).length === 0) return false;
    // Colliding minified local helper names (e.g. `function o(){}` in 50 components) explode BFS falsely
    if ((tables.functionDefCounts.get(fnName) || 0) > 2) return false;
    return true;
  }

  for (const [fnName, entries] of wrapperInfos.entries()) {
    const sites = callSitesByCallee.get(fnName) || [];
    for (const site of sites) {
      for (const entry of entries) {
        if (!isSafeWrapperFn(fnName, entry.fnDef)) continue;
        frontier.push({
          hop: 1,
          fnName,
          entry,
          site,
          bindings: new Map(),
          emittedRef: null,
          visitedFns: new Set([fnName]),
        });
      }
    }
  }

  while (frontier.length > 0 && bfsTasksProcessed < MAX_BFS_TASKS) {
    const nextFrontier = [];
    for (const task of frontier) {
      if (bfsTasksProcessed >= MAX_BFS_TASKS) break;
      bfsTasksProcessed += 1;
      const { hop, fnName, entry, site, bindings, emittedRef, visitedFns } = task;
      const visitKey = `${fnName}@${site.callNode.start}:${entry.sinkCallNode.start}:${hop}`;
      if (propagatedCallers.has(visitKey)) continue;
      propagatedCallers.add(visitKey);

      const newBindings = new Map(bindings);
      const params = entry.fnDef.params || [];
      const callArgs = site.callNode.arguments || [];
      const extraCallerFields = new Set();

      for (let i = 0; i < params.length; i++) {
        const pName = params[i];
        const argNode = unwrapExpr(callArgs[i]);
        if (!argNode) continue;

        if (argNode.type === "Identifier") {
          if (bindings.has(argNode.name)) {
            newBindings.set(pName, bindings.get(argNode.name));
          } else if (argNode.name !== pName) {
            newBindings.set(pName, argNode);
          }
        } else {
          newBindings.set(pName, argNode);
        }

        for (const fk of extractWrapperArgFields(argNode, bindings)) {
          extraCallerFields.add(fk);
        }
      }

      let currentEmitted = emittedRef;
      if (extraCallerFields.size > 0 && entry.directRef) {
        entry.directRef.fields = Array.from(
          new Set([...entry.directRef.fields, ...extraCallerFields])
        ).sort();
      }
      if (currentEmitted) {
        if (extraCallerFields.size > 0) {
          currentEmitted.fields = Array.from(
            new Set([...currentEmitted.fields, ...extraCallerFields])
          ).sort();
        }
      } else {
        const reEvaluated = analyzeSinkCall(entry.sinkCallNode, tables, newBindings, entry.scopeRoot);
        if (
          reEvaluated.isSink &&
          reEvaluated.resolved &&
          reEvaluated.resolved.value &&
          !reEvaluated.resolved.value.startsWith("${")
        ) {
          for (const argNode of callArgs) {
            markTargetStrings(argNode);
          }
          currentEmitted = emitSinkRef(
            reEvaluated,
            site.callNode,
            Array.from(extraCallerFields),
            hop === 1 ? "high" : "medium"
          );
        }
      }

      if (hop < MAX_HOPS && site.parentFnName && tables.functions.has(site.parentFnName)) {
        const nextFn = site.parentFnName;
        // Stop cyclic or sink-wrapper re-entry (e.g. At -> onExpired -> Bs.logout -> At)
        if (!visitedFns.has(nextFn) && !wrapperInfos.has(nextFn)) {
          const upperFnDef = tables.functions.get(nextFn);
          if (isSafeWrapperFn(nextFn, upperFnDef)) {
            const nextVisited = new Set(visitedFns);
            nextVisited.add(nextFn);
            const upperSites = callSitesByCallee.get(nextFn) || [];
            for (const upperSite of upperSites) {
              nextFrontier.push({
                hop: hop + 1,
                fnName: nextFn,
                entry: {
                  fnDef: upperFnDef,
                  sinkCallNode: entry.sinkCallNode,
                  scopeRoot: entry.scopeRoot,
                  sink: entry.sink,
                },
                site: upperSite,
                bindings: newBindings,
                emittedRef: currentEmitted,
                visitedFns: nextVisited,
              });
            }
          }
        }
      }
    }
    frontier = nextFrontier;
  }

  const finalStrings = strings.filter((s) => !sinkStringOffsets.has(s.start_offset));

  return {
    refs,
    strings: finalStrings,
    sast_hints: sastHints,
    stats: {
      ref_count: refs.length,
      string_count: finalStrings.length,
      sast_count: sastHints.length,
      total_string_candidates: totalStringCandidates,
      limited,
    },
  };
}

function main() {
  const raw = fs.readFileSync(0, "utf8");
  const input = raw ? JSON.parse(raw) : { code: "" };
  const result = analyzeJs(input);
  process.stdout.write(JSON.stringify(result));
}

if (require.main === module) {
  main();
} else {
  module.exports = { analyzeJs };
}
