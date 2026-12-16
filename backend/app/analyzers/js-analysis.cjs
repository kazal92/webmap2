#!/usr/bin/env node
"use strict";

/**
 * WebMap2 Clean-Room Babel AST Analyzer (Universal Scope-Safe + Factory + Traffic Prefix)
 *
 * Extracts:
 * - Direct HTTP sinks: fetch (+ Request), axios, axios.create instances (top-level & store props),
 *   destructured clients, XMLHttpRequest.open (+ recursive xhr.send body), $.ajax/$.post/$.get/$.getJSON,
 *   navigator.sendBeacon
 * - Lexical scope-safe variable resolution (Babel scope.getBinding) & constant folding
 *   (nested config objects, computed keys, object spreads, || / ?? fallbacks)
 * - N-hop Sink -> Caller propagation across FunctionDeclaration, ArrowFunction, ObjectMethod,
 *   ClassMethod, ObjectProperty, CallExpression.prop (`store().request(...)`), and closure API factories
 * - Request parameter keys (object literal, const object vars, spread assignments, FormData, URLSearchParams, query)
 * - Plausible URL/path STRING literals + traffic-guided HTTP prefix reverse discovery (knownPrefixes)
 * - Unresolved dynamic HTTP sink hints for manual pentester review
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
  if (/^\/(?:_app|_error|_document)(?:$|\/)/.test(s)) return false;
  if (/^\/\/[#@]/.test(s) || s.startsWith("/*") || s.endsWith("*/")) return false;
  if (/^(?:data|mailto|javascript|tel|blob|about|urn|webpack):/i.test(s)) return false;
  if (/^https?:\/\/(?:www\.w3\.org|schemas\.|purl\.org)/i.test(s)) return false;
  if (/^(?:application|text|image|audio|video|font|multipart)\/[a-z0-9.+_-]+$/i.test(s)) return false;
  if (/^\/?\d{2,4}\/\d{1,2}(?:\/\d{1,4})?$/.test(s)) return false;
  // Filter regex-like strings e.g. /^api\/v1/[gim]
  if (s.startsWith("/") && /[\\^$()\[\]*+]/.test(s) && !s.includes("${")) return false;
  if (/^(?:https?|wss?):\/\/[^\s/]+/i.test(s)) return true;
  if (/^\/\/[a-z0-9.-]+\.[a-z]{2,}\//i.test(s)) return true;
  if (s.startsWith("/") && s.length > 1 && !s.startsWith("//")) return true;
  if ((s.startsWith("./") || s.startsWith("../")) && s.length > 2) return true;
  if (/\.(?:do|jsp|jspx|aspx|asp|php|action)(?:\?|$)/i.test(s)) return true;
  return false;
}

function normalizeKnownPrefixes(rawList) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  const seen = new Set();
  for (const item of rawList) {
    if (!item || typeof item !== "object") continue;
    let prefix = String(item.prefix || "").trim().replace(/^\/+/, "").toLowerCase();
    const origin = String(item.origin || "").trim();
    if (!prefix || !origin) continue;
    if (!prefix.endsWith("/")) prefix += "/";
    if (prefix.length < 2) continue;
    const key = `${origin}|${prefix}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ prefix, origin });
  }
  out.sort((a, b) => b.prefix.length - a.prefix.length);
  return out;
}

function matchKnownPrefix(str, knownPrefixes) {
  if (!str || typeof str !== "string" || knownPrefixes.length === 0) return null;
  const s = str.trim();
  if (s.length < 3 || s.length > 250) return null;
  if (/[\s\r\n\t"'<>\\`]/.test(s)) return null;
  if (/\.(?:png|jpe?g|gif|webp|svg|ico|bmp|css|scss|less|woff2?|ttf|eot|otf|mp3|mp4|pdf|zip|map)(?:$|\?)/i.test(s)) {
    return null;
  }
  const cleanLower = s.replace(/^\/+/, "").toLowerCase();
  for (const kp of knownPrefixes) {
    if (cleanLower.startsWith(kp.prefix) && cleanLower.length > kp.prefix.length) {
      return kp.origin;
    }
  }
  return null;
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

function isFnExprNode(node) {
  return Boolean(node && (node.type === "ArrowFunctionExpression" || node.type === "FunctionExpression"));
}

function collectSymbolTables(ast) {
  const stringVars = new Map();
  const uniqueVarInits = new Map();
  const objectVars = new Map();
  const objectKeysVars = new Map();
  const objectExprNodes = new Map();
  const formDataVars = new Map();
  const urlSearchVars = new Map();
  const axiosInstances = new Map();
  const axiosPropInstances = new Map();
  const storeAxiosProps = new WeakMap();
  const axiosModuleNames = new Set(["axios"]);
  const optionsClientInstances = new Map();
  const pendingOptionsClients = [];
  const identAliases = new Map();
  const pendingCreateCalls = [];
  const pendingPropCreateCalls = [];
  const destructuredClients = new Map();
  const destructuredPatterns = [];
  const functions = new Map();
  const fnKeyByFnNode = new WeakMap();
  const objectLiteralMethods = new WeakMap();
  const factoryFnKeySet = new Set();
  const factoriesByPropName = new Map();
  const factoryByKey = new Map();
  const pendingFactoryVars = [];
  const factoryInstances = new Map();
  const factoryInstanceByDecl = new WeakMap();
  const functionDefCounts = new Map();
  const classMethodKeys = new Set();
  const varDefCounts = new Map();
  const objectEvalCache = new WeakMap();
  const thisStringProps = new Map();
  const thisPropDefCounts = new Map();
  const classThisProps = new WeakMap();

  function recordThisProp(classNode, propName, val) {
    if (!propName || typeof val !== "string" || !val) return;
    const cnt = (thisPropDefCounts.get(propName) || 0) + 1;
    thisPropDefCounts.set(propName, cnt);
    if (cnt === 1) {
      thisStringProps.set(propName, val);
    } else {
      thisStringProps.delete(propName);
    }
    if (classNode) {
      if (!classThisProps.has(classNode)) {
        classThisProps.set(classNode, new Map());
      }
      classThisProps.get(classNode).set(propName, val);
    }
  }

  function bumpVarDef(name) {
    if (!name) return;
    varDefCounts.set(name, (varDefCounts.get(name) || 0) + 1);
  }

  function paramNamesOf(fnNode) {
    return (fnNode.params || []).map((rawP, idx) => {
      const p = rawP.type === "TSParameterProperty" ? rawP.parameter : rawP;
      if (p.type === "Identifier") return p.name;
      if (p.type === "AssignmentPattern" && p.left.type === "Identifier") return p.left.name;
      return `arg${idx}`;
    });
  }

  function paramDefaultsOf(fnNode) {
    return (fnNode.params || []).map((rawP) => {
      const p = rawP.type === "TSParameterProperty" ? rawP.parameter : rawP;
      if (p.type === "AssignmentPattern" && p.right) return p.right;
      return null;
    });
  }

  function registerFunction(key, fnNode, fnScope = null) {
    if (!key || !fnNode) return;
    functionDefCounts.set(key, (functionDefCounts.get(key) || 0) + 1);
    functions.set(key, {
      name: key,
      params: paramNamesOf(fnNode),
      paramDefaults: paramDefaultsOf(fnNode),
      node: fnNode,
      fnScope,
    });
    fnKeyByFnNode.set(fnNode, key);
  }

  function extractReturnedObjectExpr(fnNode) {
    if (!fnNode || !fnNode.body) return null;
    const body = unwrapExpr(fnNode.body);
    if (!body) return null;
    if (body.type === "ObjectExpression") return body;
    if (body.type === "BlockStatement" && Array.isArray(body.body)) {
      for (const st of body.body) {
        if (st && st.type === "ReturnStatement" && st.argument) {
          const arg = unwrapExpr(st.argument);
          if (arg && arg.type === "ObjectExpression") return arg;
        }
      }
    }
    return null;
  }

  function tryRegisterFactory(factoryKey, propName, fnNode, fnPath) {
    if (!fnNode || (fnNode.params || []).length === 0) return false;
    const retObj = extractReturnedObjectExpr(fnNode);
    if (!retObj || !Array.isArray(retObj.properties) || retObj.properties.length === 0) return false;

    const factoryMethods = new Map();
    const fnScope = fnPath ? fnPath.scope : null;

    for (const prop of retObj.properties) {
      if (prop.type === "ObjectMethod") {
        const mName = getPropName(prop.key);
        if (!mName) continue;
        const mKey = `__factory__${retObj.start}.${mName}`;
        registerFunction(mKey, prop, fnScope);
        factoryFnKeySet.add(mKey);
        factoryMethods.set(mName, mKey);
      } else if (prop.type === "ObjectProperty") {
        const mName = getPropName(prop.key);
        const val = unwrapExpr(prop.value);
        if (mName && isFnExprNode(val)) {
          const mKey = `__factory__${retObj.start}.${mName}`;
          registerFunction(mKey, val, fnScope);
          factoryFnKeySet.add(mKey);
          factoryMethods.set(mName, mKey);
        }
      }
    }

    if (factoryMethods.size === 0) return false;

    const factoryDef = {
      factoryKey,
      propName: propName || null,
      params: paramNamesOf(fnNode),
      paramDefaults: paramDefaultsOf(fnNode),
      methods: factoryMethods,
      objNode: retObj,
    };
    factoryByKey.set(factoryKey, factoryDef);
    if (propName) {
      if (!factoriesByPropName.has(propName)) factoriesByPropName.set(propName, []);
      factoriesByPropName.get(propName).push(factoryDef);
    }
    return true;
  }

  function evalObjectExpr(rawNode, scope = null, depth = 0, visitedIds = new Set()) {
    if (depth > 14) return null;
    const node = unwrapExpr(rawNode);
    if (!node) return null;

    if (visitedIds.size === 0 && objectEvalCache.has(node)) {
      const cached = objectEvalCache.get(node);
      return cached === "COMPUTING" ? null : cached;
    }

    if (node.type === "ObjectExpression") {
      if (visitedIds.size === 0) objectEvalCache.set(node, "COMPUTING");
      const out = new Map();
      for (const prop of node.properties) {
        if (prop.type === "SpreadElement") {
          const sub = evalObjectExpr(prop.argument, scope, depth + 1, visitedIds);
          if (sub) {
            for (const [k, v] of sub.entries()) out.set(k, v);
          }
        } else if (prop.type === "ObjectProperty") {
          const k = getPropName(prop.key);
          if (!k) continue;
          const val = unwrapExpr(prop.value);
          if (!val) continue;
          if (val.type === "ObjectExpression") {
            const sub = evalObjectExpr(val, scope, depth + 1, visitedIds);
            if (sub) out.set(k, sub);
          } else {
            const ev = evalSimpleExpr(val, scope, depth + 1, visitedIds);
            if (ev && !ev.dynamic) {
              out.set(k, ev.value);
            } else {
              const sub = evalObjectExpr(val, scope, depth + 1, visitedIds);
              if (sub) out.set(k, sub);
            }
          }
        }
      }
      if (visitedIds.size === 0) objectEvalCache.set(node, out);
      return out;
    }

    if (node.type === "LogicalExpression" && (node.operator === "||" || node.operator === "??")) {
      const leftMap = evalObjectExpr(node.left, scope, depth + 1, visitedIds);
      if (leftMap && leftMap.size > 0) return leftMap;
      return evalObjectExpr(node.right, scope, depth + 1, visitedIds);
    }

    if (node.type === "MemberExpression") {
      const objMap = evalObjectExpr(node.object, scope, depth + 1, visitedIds);
      if (!objMap) return null;
      let prop = null;
      if (!node.computed) {
        prop = getPropName(node.property);
      } else {
        const kev = evalSimpleExpr(node.property, scope, depth + 1, visitedIds);
        if (kev && !kev.dynamic) prop = kev.value;
      }
      if (prop && objMap.has(prop)) {
        const val = objMap.get(prop);
        return val instanceof Map ? val : null;
      }
      return null;
    }

    if (node.type === "Identifier") {
      const visitKey = `${scope ? scope.uid : 0}:${node.name}`;
      if (visitedIds.has(visitKey)) return null;
      const nextVisited = new Set(visitedIds);
      nextVisited.add(visitKey);
      const binding = scope ? scope.getBinding(node.name) : null;
      if (binding) {
        if (binding.path && binding.path.isVariableDeclarator() && binding.path.node.init) {
          return evalObjectExpr(binding.path.node.init, binding.path.scope, depth + 1, nextVisited);
        }
        return null;
      }
      if ((varDefCounts.get(node.name) || 0) <= 1 && uniqueVarInits.has(node.name)) {
        const u = uniqueVarInits.get(node.name);
        return evalObjectExpr(u.node, u.scope, depth + 1, nextVisited);
      }
    }

    return null;
  }

  function evalSimpleExpr(rawNode, scope = null, depth = 0, visitedIds = new Set()) {
    if (depth > 16) return null;
    const node = unwrapExpr(rawNode);
    if (!node) return null;
    if (node.type === "StringLiteral") return { value: node.value, dynamic: false };
    if (node.type === "Identifier") {
      const visitKey = `${scope ? scope.uid : 0}:${node.name}`;
      if (visitedIds.has(visitKey)) return null;
      const nextVisited = new Set(visitedIds);
      nextVisited.add(visitKey);

      const binding = scope ? scope.getBinding(node.name) : null;
      if (binding) {
        if (binding.path && binding.path.isVariableDeclarator() && binding.path.node.init) {
          return evalSimpleExpr(binding.path.node.init, binding.path.scope, depth + 1, nextVisited);
        }
        return null;
      }
      if ((varDefCounts.get(node.name) || 0) <= 1) {
        if (stringVars.has(node.name)) return { value: stringVars.get(node.name), dynamic: false };
        if (uniqueVarInits.has(node.name)) {
          const u = uniqueVarInits.get(node.name);
          return evalSimpleExpr(u.node, u.scope, depth + 1, nextVisited);
        }
      }
      return null;
    }
    if (node.type === "MemberExpression") {
      let prop = null;
      if (!node.computed) {
        prop = getPropName(node.property);
      } else {
        const kev = evalSimpleExpr(node.property, scope, depth + 1, visitedIds);
        if (kev && !kev.dynamic) prop = kev.value;
      }
      const objExpr = unwrapExpr(node.object);
      if (objExpr && objExpr.type === "ThisExpression" && prop) {
        const cls = scope && scope.path
          ? scope.path.findParent((p) => p.isClassDeclaration() || p.isClassExpression())
          : null;
        const clsMap = cls ? classThisProps.get(cls.node) : null;
        if (clsMap && clsMap.has(prop)) {
          return { value: clsMap.get(prop), dynamic: false };
        }
        if (thisStringProps.has(prop)) {
          return { value: thisStringProps.get(prop), dynamic: false };
        }
      }
      const objMap = evalObjectExpr(node.object, scope, depth + 1, visitedIds);
      if (objMap && prop && objMap.has(prop)) {
        const val = objMap.get(prop);
        if (typeof val === "string") {
          return { value: val, dynamic: false };
        }
      }
      if (!node.computed) {
        const objNode = unwrapExpr(node.object);
        if (objNode && objNode.type === "Identifier" && prop) {
          const hasBinding = scope ? Boolean(scope.getBinding(objNode.name)) : false;
          if (!hasBinding && (varDefCounts.get(objNode.name) || 0) <= 1) {
            const obj = objectVars.get(objNode.name);
            if (obj && obj.has(prop)) {
              return { value: obj.get(prop), dynamic: false };
            }
          }
        }
      }
      return null;
    }
    if (node.type === "LogicalExpression" && (node.operator === "||" || node.operator === "??")) {
      const l = evalSimpleExpr(node.left, scope, depth + 1, visitedIds);
      if (l && !l.dynamic && l.value) return l;
      return evalSimpleExpr(node.right, scope, depth + 1, visitedIds);
    }
    if (node.type === "NewExpression" && node.callee.type === "Identifier" && node.callee.name === "URL") {
      const pEv = evalSimpleExpr(node.arguments[0], scope, depth + 1, visitedIds);
      const bEv = evalSimpleExpr(node.arguments[1], scope, depth + 1, visitedIds);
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
          const res = evalSimpleExpr(expr, scope, depth + 1, visitedIds);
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
      const l = evalSimpleExpr(node.left, scope, depth + 1, visitedIds);
      const r = evalSimpleExpr(node.right, scope, depth + 1, visitedIds);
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
        if (arg && arg.type === "Identifier" && (varDefCounts.get(arg.name) || 0) <= 1) {
          const keys = objectKeysVars.get(arg.name);
          if (keys) keys.forEach((k) => outSet.add(k));
        }
      }
    }
  }

  function recordObjPropMethod(parentObj, propName, fnKey) {
    if (!parentObj || !propName || !fnKey) return;
    if (!objectLiteralMethods.has(parentObj)) {
      objectLiteralMethods.set(parentObj, new Map());
    }
    objectLiteralMethods.get(parentObj).set(propName, fnKey);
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
        registerFunction(path.node.id.name, path.node, path.scope);
        tryRegisterFactory(path.node.id.name, path.node.id.name, path.node, path);
      }
    },
    ObjectMethod(path) {
      if (fnKeyByFnNode.has(path.node)) return;
      const mName = getPropName(path.node.key);
      if (!mName) return;
      const parentObj = path.parentPath && path.parentPath.isObjectExpression() ? path.parentPath.node : null;
      let fnKey = mName;
      if (
        path.parentPath &&
        path.parentPath.parent &&
        path.parentPath.parent.type === "VariableDeclarator" &&
        path.parentPath.parent.id.type === "Identifier"
      ) {
        fnKey = `${path.parentPath.parent.id.name}.${mName}`;
      } else if (parentObj && !path.findParent((p) => p.isClassDeclaration() || p.isClassExpression())) {
        fnKey = `__objprop__${parentObj.start}.${mName}`;
      }
      registerFunction(fnKey, path.node, path.scope);
      if (parentObj) recordObjPropMethod(parentObj, mName, fnKey);
      tryRegisterFactory(fnKey, mName, path.node, path);
    },
    ObjectProperty(path) {
      const propName = getPropName(path.node.key);
      const val = unwrapExpr(path.node.value);
      const parentObj = path.parentPath && path.parentPath.isObjectExpression() ? path.parentPath.node : null;
      if (!propName || !val || !parentObj) return;

      if (val.type === "CallExpression") {
        const chain = getMemberChain(val.callee);
        if (chain && chain.length === 2 && chain[1] === "create") {
          pendingPropCreateCalls.push({
            propName,
            objName: chain[0],
            cfgArg: val.arguments[0],
            scope: path.scope,
            parentObjNode: parentObj,
          });
        }
      }

      if (isFnExprNode(val) && !fnKeyByFnNode.has(val)) {
        let fnKey = `__objprop__${parentObj.start}.${propName}`;
        if (
          path.parentPath &&
          path.parentPath.parent &&
          path.parentPath.parent.type === "VariableDeclarator" &&
          path.parentPath.parent.id.type === "Identifier"
        ) {
          fnKey = `${path.parentPath.parent.id.name}.${propName}`;
        }
        registerFunction(fnKey, val, path.get("value").scope);
        recordObjPropMethod(parentObj, propName, fnKey);
        tryRegisterFactory(fnKey, propName, val, path.get("value"));
      }
    },
    ClassMethod(path) {
      const mName = getPropName(path.node.key);
      if (!mName) return;
      const cls = path.findParent((p) => p.isClassDeclaration() || p.isClassExpression());
      if (cls && cls.node.id && cls.node.id.name) {
        const fullKey = `${cls.node.id.name}.${mName}`;
        classMethodKeys.add(fullKey);
        registerFunction(fullKey, path.node, path.scope);
      } else {
        registerFunction(mName, path.node, path.scope);
      }
    },
    ClassProperty(path) {
      const propName = getPropName(path.node.key);
      if (!propName || !path.node.value) return;
      const ev = evalSimpleExpr(path.node.value, path.scope);
      if (ev && !ev.dynamic) {
        const cls = path.findParent((p) => p.isClassDeclaration() || p.isClassExpression());
        recordThisProp(cls ? cls.node : null, propName, ev.value);
      }
    },
    VariableDeclarator(path) {
      const { id } = path.node;
      if (id.type === "Identifier") bumpVarDef(id.name);
      const init = unwrapExpr(path.node.init);
      if (!init) return;

      if (id.type === "Identifier") {
        const name = id.name;
        if (!uniqueVarInits.has(name)) {
          uniqueVarInits.set(name, { node: init, scope: path.scope });
        }
        if (init.type === "StringLiteral") {
          stringVars.set(name, init.value);
          return;
        }
        if (init.type === "TemplateLiteral" || init.type === "BinaryExpression" || init.type === "NewExpression") {
          const ev = evalSimpleExpr(init, path.scope);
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
                if (val && !isFnExprNode(val)) {
                  const ev = evalSimpleExpr(val, path.scope);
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
          if (chain && chain.length === 2 && (chain[1] === "create" || chain[1] === "extend")) {
            const cRoot = chain[0];
            if (cRoot === "ky" || cRoot === "ofetch" || cRoot === "$fetch") {
              pendingOptionsClients.push({
                varName: name,
                kind: cRoot === "ky" ? "ky" : "ofetch",
                parentName: "",
                cfgArg: init.arguments[0],
                scope: path.scope,
              });
              return;
            }
            if (chain[1] === "extend") {
              pendingOptionsClients.push({
                varName: name,
                kind: "",
                parentName: cRoot,
                cfgArg: init.arguments[0],
                scope: path.scope,
              });
            }
            if (chain[1] === "create") {
              pendingCreateCalls.push({ varName: name, objName: cRoot, cfgArg: init.arguments[0], scope: path.scope });
              if (cRoot === "axios") {
                let baseURL = "";
                const cfg = unwrapExpr(init.arguments[0]);
                if (cfg && cfg.type === "ObjectExpression") {
                  for (const prop of cfg.properties) {
                    if (prop.type === "ObjectProperty" && getPropName(prop.key) === "baseURL") {
                      const ev = evalSimpleExpr(prop.value, path.scope);
                      if (ev && !ev.dynamic) baseURL = ev.value;
                    }
                  }
                }
                axiosInstances.set(name, baseURL);
                return;
              }
            }
          }
          const calleeU = unwrapExpr(init.callee);
          let tailCalleeName = null;
          if (calleeU && calleeU.type === "Identifier") {
            tailCalleeName = calleeU.name;
          } else if (calleeU && calleeU.type === "MemberExpression" && !calleeU.computed) {
            tailCalleeName = getPropName(calleeU.property);
          }
          if (tailCalleeName && (init.arguments || []).length >= 1) {
            pendingFactoryVars.push({
              varName: name,
              declNode: path.node,
              calleeName: tailCalleeName,
              args: init.arguments || [],
              scope: path.scope,
            });
          }
        }
        if (isFnExprNode(init)) {
          registerFunction(name, init, path.scope);
          tryRegisterFactory(name, name, init, path.get("init"));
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
        } else if (obj && obj.type === "ThisExpression" && prop) {
          const ev = evalSimpleExpr(path.node.right, path.scope);
          if (ev && !ev.dynamic) {
            const cls = path.findParent((p) => p.isClassDeclaration() || p.isClassExpression());
            recordThisProp(cls ? cls.node : null, prop, ev.value);
          }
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

  function extractBaseUrlFromCfg(cfgArg, scope) {
    let baseURL = "";
    const cfg = unwrapExpr(cfgArg);
    if (cfg && cfg.type === "ObjectExpression") {
      for (const prop of cfg.properties) {
        if (prop.type !== "ObjectProperty") continue;
        const pk = getPropName(prop.key);
        if (!pk) continue;
        const pkl = pk.toLowerCase();
        if (pkl === "baseurl" || pkl === "prefixurl") {
          const ev = evalSimpleExpr(prop.value, scope);
          if (ev && !ev.dynamic) baseURL = ev.value;
        }
      }
    }
    return baseURL;
  }

  for (const item of pendingCreateCalls) {
    if (axiosModuleNames.has(item.objName) || axiosInstances.has(item.objName)) {
      axiosInstances.set(item.varName, extractBaseUrlFromCfg(item.cfgArg, item.scope));
    }
  }

  for (const item of pendingOptionsClients) {
    if (item.parentName) {
      const parentInst = optionsClientInstances.get(item.parentName);
      if (parentInst) {
        const ownBase = extractBaseUrlFromCfg(item.cfgArg, item.scope);
        optionsClientInstances.set(item.varName, {
          kind: parentInst.kind,
          baseURL: ownBase || parentInst.baseURL || "",
        });
      }
    } else {
      optionsClientInstances.set(item.varName, {
        kind: item.kind,
        baseURL: extractBaseUrlFromCfg(item.cfgArg, item.scope),
      });
    }
  }

  for (let pass = 0; pass < 2; pass++) {
    for (const [dst, src] of identAliases.entries()) {
      if (optionsClientInstances.has(src) && !optionsClientInstances.has(dst)) {
        optionsClientInstances.set(dst, optionsClientInstances.get(src));
      }
    }
  }

  for (const item of pendingPropCreateCalls) {
    if (axiosModuleNames.has(item.objName) || axiosInstances.has(item.objName)) {
      const baseURL = extractBaseUrlFromCfg(item.cfgArg, item.scope);
      axiosPropInstances.set(item.propName, baseURL);
      if (item.parentObjNode) {
        if (!storeAxiosProps.has(item.parentObjNode)) {
          storeAxiosProps.set(item.parentObjNode, new Map());
        }
        storeAxiosProps.get(item.parentObjNode).set(item.propName, baseURL);
      }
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

  // Bind closure factory instances (e.g. `c1 = ji.getState().createApiClient("v1/front/auth")`)
  for (const item of pendingFactoryVars) {
    let factory = factoryByKey.get(item.calleeName) || null;
    if (!factory && factoriesByPropName.has(item.calleeName)) {
      const list = factoriesByPropName.get(item.calleeName);
      if (list.length === 1) factory = list[0];
    }
    if (!factory) continue;
    const capturedBindings = new Map();
    for (let i = 0; i < factory.params.length; i++) {
      const pName = factory.params[i];
      const argNode = unwrapExpr(item.args[i]) || unwrapExpr(factory.paramDefaults[i]);
      if (!argNode) continue;
      const ev = evalSimpleExpr(argNode, item.scope);
      if (ev && !ev.dynamic) {
        capturedBindings.set(pName, { resolved: ev });
      } else {
        capturedBindings.set(pName, { node: argNode, env: null, scope: item.scope });
      }
    }
    const inst = { factory, capturedBindings };
    factoryInstanceByDecl.set(item.declNode, inst);
    factoryInstances.set(item.varName, inst);
  }

  function extractPayloadKeys(rawNode, paramEnv, scope = null) {
    const bodyFields = new Set();
    const queryFields = new Set();
    const visitedNodes = new Set();
    const visitedFrameIds = new Set();

    function visitPayload(rn, curEnv, curScope, depth = 0) {
      if (depth > 12) return;
      const n = unwrapExpr(rn);
      if (!n) return;
      if (n.type === "Identifier") {
        const frameId = curEnv ? curEnv.id : 0;
        const fk = `${frameId}:${n.name}`;
        if (visitedFrameIds.has(fk)) return;
        visitedFrameIds.add(fk);
        if (curEnv && curEnv.map.has(n.name)) {
          const bound = curEnv.map.get(n.name);
          if (bound && bound.node) {
            visitPayload(bound.node, bound.env || null, bound.scope || null, depth + 1);
          }
          return;
        }
        // Skip global lookup if identifier is declared multiple times across minified scopes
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
      if (visitedNodes.has(n)) return;
      visitedNodes.add(n);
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
        if (n.arguments[0]) visitPayload(n.arguments[0], curEnv, curScope, depth + 1);
        return;
      }
      if (n.type === "CallExpression") {
        const chain = getMemberChain(n.callee);
        if (chain && chain.join(".") === "JSON.stringify" && n.arguments[0]) {
          visitPayload(n.arguments[0], curEnv, curScope, depth + 1);
        }
      }
    }

    visitPayload(rawNode, paramEnv || null, scope, 0);
    return { bodyFields, queryFields };
  }

  return {
    stringVars,
    uniqueVarInits,
    objectVars,
    objectKeysVars,
    objectExprNodes,
    formDataVars,
    urlSearchVars,
    axiosInstances,
    axiosPropInstances,
    storeAxiosProps,
    optionsClientInstances,
    destructuredClients,
    functions,
    fnKeyByFnNode,
    objectLiteralMethods,
    factoryFnKeySet,
    factoryInstances,
    factoryInstanceByDecl,
    functionDefCounts,
    classMethodKeys,
    varDefCounts,
    thisStringProps,
    classThisProps,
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

function collectLocalVarObjectAssignments(rootNode, varName, outExprs, depth = 0) {
  if (!rootNode || typeof rootNode !== "object" || depth > 24 || !varName) return;
  if (
    rootNode.type === "AssignmentExpression" &&
    rootNode.operator === "=" &&
    rootNode.left &&
    rootNode.left.type === "Identifier" &&
    rootNode.left.name === varName
  ) {
    const r = unwrapExpr(rootNode.right);
    if (r && r.type === "ObjectExpression") {
      outExprs.push(r);
    }
  }
  for (const key of Object.keys(rootNode)) {
    if (key === "loc" || key === "start" || key === "end") continue;
    const child = rootNode[key];
    if (Array.isArray(child)) {
      for (const el of child) {
        if (el && typeof el.type === "string") {
          collectLocalVarObjectAssignments(el, varName, outExprs, depth + 1);
        }
      }
    } else if (child && typeof child.type === "string") {
      if (!/Function|Method/.test(child.type)) {
        collectLocalVarObjectAssignments(child, varName, outExprs, depth + 1);
      }
    }
  }
}

function analyzeSinkCall(callNode, tables, paramEnv, enclosingFnBody, callScope = null) {
  const callee = unwrapExpr(callNode.callee);
  const args = callNode.arguments || [];
  const chain = getMemberChain(callee);

  function resolveAxiosCallee(exprNode, scope) {
    const u = unwrapExpr(exprNode);
    if (!u || u.type !== "Identifier") return null;
    if (u.name === "axios" || tables.axiosInstances.has(u.name)) {
      return { isAxios: true, baseURL: tables.axiosInstances.get(u.name) || "" };
    }
    const binding = scope ? scope.getBinding(u.name) : null;
    if (binding && binding.path && binding.path.isVariableDeclarator() && binding.path.node.init) {
      const init = unwrapExpr(binding.path.node.init);
      if (init && init.type === "MemberExpression" && !init.computed) {
        const prop = getPropName(init.property);
        if (prop && tables.axiosPropInstances.has(prop)) {
          let baseURL = tables.axiosPropInstances.get(prop) || "";
          if (binding.path.parentPath) {
            const encObj = binding.path.findParent((p) => p.isObjectExpression());
            if (encObj && tables.storeAxiosProps.has(encObj.node)) {
              const sMap = tables.storeAxiosProps.get(encObj.node);
              if (sMap.has(prop)) baseURL = sMap.get(prop) || baseURL;
            }
          }
          return { isAxios: true, baseURL };
        }
      }
    }
    return null;
  }

  function lookupMemberOnExpr(rawObjNode, propName, curEnv, curScope, visited = new Set(), depth = 0) {
    if (depth > 8 || !propName) return { found: false, definiteMissing: false };
    let objNode = unwrapExpr(rawObjNode);
    let activeEnv = curEnv;
    let activeScope = curScope;
    const seen = new Set(visited);

    while (objNode && objNode.type === "Identifier") {
      const frameId = activeEnv ? activeEnv.id : 0;
      const vk = `${frameId}:${objNode.name}`;
      if (seen.has(vk)) return { found: false, definiteMissing: false };
      seen.add(vk);

      if (activeEnv && activeEnv.map.has(objNode.name)) {
        const bound = activeEnv.map.get(objNode.name);
        if (bound && bound.resolved) return { found: false, definiteMissing: false };
        if (bound && bound.node) {
          objNode = unwrapExpr(bound.node);
          activeEnv = bound.env || null;
          activeScope = bound.scope || activeScope;
        } else {
          return { found: false, definiteMissing: false };
        }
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
        if (k === propName) {
          return { found: true, valueNode: prop.value, env: activeEnv, scope: activeScope, definiteMissing: false };
        }
      } else if (prop.type === "SpreadElement") {
        const sub = lookupMemberOnExpr(prop.argument, propName, activeEnv, activeScope, seen, depth + 1);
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

  function evalMissingCheck(rawTestNode, curEnv, curScope, visited, depth) {
    const t = unwrapExpr(rawTestNode);
    if (!t) return null;
    if (
      t.type === "BinaryExpression" &&
      (t.operator === "===" || t.operator === "==" || t.operator === "!==" || t.operator === "!=")
    ) {
      let targetExpr = null;
      if (isNullishNode(t.right)) targetExpr = unwrapExpr(t.left);
      else if (isNullishNode(t.left)) targetExpr = unwrapExpr(t.right);
      if (targetExpr && targetExpr.type === "MemberExpression" && !targetExpr.computed) {
        const propName = getPropName(targetExpr.property);
        const lu = lookupMemberOnExpr(targetExpr.object, propName, curEnv, curScope, visited, depth + 1);
        const wantMissing = t.operator === "===" || t.operator === "==";
        if (lu.found) return !wantMissing;
        if (lu.definiteMissing) return wantMissing;
      }
    } else if (t.type === "UnaryExpression" && t.operator === "!") {
      const inner = unwrapExpr(t.argument);
      if (inner && inner.type === "MemberExpression" && !inner.computed) {
        const lu = lookupMemberOnExpr(inner.object, getPropName(inner.property), curEnv, curScope, visited, depth + 1);
        if (lu.found) return false;
        if (lu.definiteMissing) return true;
      }
    }
    return null;
  }

  function resolveExpr(rawNode, curEnv = paramEnv, curScope = callScope, visited = new Set(), depth = 0) {
    if (depth > 14) return null;
    const node = unwrapExpr(rawNode);
    if (!node) return null;

    if (node.type === "Identifier") {
      const frameId = curEnv ? curEnv.id : 0;
      const vk = `${frameId}:${node.name}`;
      if (visited.has(vk)) return null;
      const nextVisited = new Set(visited);
      nextVisited.add(vk);

      if (curEnv && curEnv.map.has(node.name)) {
        const bound = curEnv.map.get(node.name);
        if (bound && bound.resolved) return bound.resolved;
        if (bound && bound.node) {
          return resolveExpr(bound.node, bound.env || null, bound.scope || null, nextVisited, depth + 1);
        }
        return null;
      }

      const binding = curScope ? curScope.getBinding(node.name) : null;
      if (binding && binding.path && binding.path.isVariableDeclarator() && binding.path.node.init) {
        return resolveExpr(binding.path.node.init, curEnv, binding.path.scope, nextVisited, depth + 1);
      }
      if (binding) return null;
    }

    if (node.type === "MemberExpression") {
      if (!node.computed) {
        const propName = getPropName(node.property);
        const objExpr = unwrapExpr(node.object);
        if (objExpr && objExpr.type === "ThisExpression" && propName) {
          const cls = curScope && curScope.path
            ? curScope.path.findParent((p) => p.isClassDeclaration() || p.isClassExpression())
            : null;
          const clsMap = cls ? tables.classThisProps.get(cls.node) : null;
          if (clsMap && clsMap.has(propName)) {
            return { value: clsMap.get(propName), dynamic: false };
          }
          if (tables.thisStringProps.has(propName)) {
            return { value: tables.thisStringProps.get(propName), dynamic: false };
          }
        }
        const lu = lookupMemberOnExpr(node.object, propName, curEnv, curScope, visited, depth + 1);
        if (lu.found) {
          return resolveExpr(lu.valueNode, lu.env, lu.scope, visited, depth + 1);
        }
      }
    }

    if (node.type === "ConditionalExpression") {
      const missingState = evalMissingCheck(node.test, curEnv, curScope, visited, depth + 1);
      if (missingState === true) return resolveExpr(node.consequent, curEnv, curScope, visited, depth + 1);
      if (missingState === false) return resolveExpr(node.alternate, curEnv, curScope, visited, depth + 1);
      const tU = unwrapExpr(node.test);
      if (tU && tU.type === "MemberExpression" && !tU.computed) {
        const lu = lookupMemberOnExpr(tU.object, getPropName(tU.property), curEnv, curScope, visited, depth + 1);
        if (lu.found) return resolveExpr(node.consequent, curEnv, curScope, visited, depth + 1);
        if (lu.definiteMissing) return resolveExpr(node.alternate, curEnv, curScope, visited, depth + 1);
      }
      if (isNullishNode(tU)) {
        return resolveExpr(node.alternate, curEnv, curScope, visited, depth + 1);
      }
      const testRes = resolveExpr(tU, curEnv, curScope, visited, depth + 1);
      if (testRes) {
        if (testRes.value === "" && !testRes.dynamic) {
          return resolveExpr(node.alternate, curEnv, curScope, visited, depth + 1);
        }
        if (testRes.value && testRes.value.length > 0) {
          return resolveExpr(node.consequent, curEnv, curScope, visited, depth + 1);
        }
      }
    }

    if (node.type === "LogicalExpression" && (node.operator === "||" || node.operator === "??")) {
      const l = resolveExpr(node.left, curEnv, curScope, visited, depth + 1);
      if (l && l.value) return l;
      return resolveExpr(node.right, curEnv, curScope, visited, depth + 1);
    }

    if (node.type === "NewExpression" && node.callee.type === "Identifier" && node.callee.name === "URL") {
      const pEv = resolveExpr(node.arguments[0], curEnv, curScope, visited, depth + 1);
      const bEv = resolveExpr(node.arguments[1], curEnv, curScope, visited, depth + 1);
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
          const inner = resolveExpr(node.expressions[i], curEnv, curScope, visited, depth + 1);
          if (inner && !inner.dynamic) {
            out += inner.value;
          } else if (inner && inner.dynamic && inner.value) {
            dynamic = true;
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
      const l = resolveExpr(node.left, curEnv, curScope, visited, depth + 1);
      const r = resolveExpr(node.right, curEnv, curScope, visited, depth + 1);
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

    return tables.evalSimpleExpr(node, curScope);
  }

  function extractFromOptionsObject(rawOptsNode, curEnv = paramEnv, curScope = callScope, resolveSpreads = true) {
    let method = null;
    let urlExpr = null;
    let urlEnv = curEnv;
    let urlScope = curScope;
    let baseURL = "";
    const fields = new Set();
    const queryFields = new Set();

    let targetObj = unwrapExpr(rawOptsNode);
    let activeEnv = curEnv;
    let activeScope = curScope;
    const seenOptsIds = new Set();

    for (let step = 0; step < 8 && targetObj && targetObj.type === "Identifier"; step++) {
      const frameId = activeEnv ? activeEnv.id : 0;
      const vk = `${frameId}:${targetObj.name}`;
      if (seenOptsIds.has(vk)) break;
      seenOptsIds.add(vk);

      if (activeEnv && activeEnv.map.has(targetObj.name)) {
        const bound = activeEnv.map.get(targetObj.name);
        if (bound && bound.node) {
          targetObj = unwrapExpr(bound.node);
          activeEnv = bound.env || null;
          activeScope = bound.scope || activeScope;
        } else {
          break;
        }
      } else if (tables.objectExprNodes.has(targetObj.name) && (tables.varDefCounts.get(targetObj.name) || 0) <= 1) {
        targetObj = tables.objectExprNodes.get(targetObj.name);
      } else {
        break;
      }
    }

    if (!targetObj || targetObj.type !== "ObjectExpression") {
      return { method, urlExpr, urlEnv, urlScope, baseURL, fields, queryFields };
    }

    const visitedOptObjs = new Set();
    function consumeOptionObj(objNode, objEnv, objScope) {
      if (!objNode || visitedOptObjs.has(objNode)) return;
      visitedOptObjs.add(objNode);
      for (const prop of objNode.properties) {
        if (prop.type === "SpreadElement") {
          if (resolveSpreads) {
            const spArg = unwrapExpr(prop.argument);
            if (spArg && spArg.type === "Identifier" && enclosingFnBody) {
              const assignedObjs = [];
              collectLocalVarObjectAssignments(enclosingFnBody, spArg.name, assignedObjs);
              for (const aObj of assignedObjs) {
                consumeOptionObj(aObj, objEnv, objScope);
              }
            }
          }
          continue;
        }
        if (prop.type !== "ObjectProperty") continue;
        const key = getPropName(prop.key);
        if (!key) continue;
        const kl = key.toLowerCase();
        if (kl === "method" || kl === "type") {
          const ev = resolveExpr(prop.value, objEnv, objScope);
          if (ev && !ev.dynamic) method = ev.value.toUpperCase();
        } else if (kl === "url") {
          urlExpr = prop.value;
          urlEnv = objEnv;
          urlScope = objScope;
        } else if (kl === "baseurl") {
          const ev = resolveExpr(prop.value, objEnv, objScope);
          if (ev && !ev.dynamic) baseURL = ev.value;
        } else if (kl === "body" || kl === "data" || kl === "json") {
          const res = tables.extractPayloadKeys(prop.value, objEnv, objScope);
          res.bodyFields.forEach((f) => fields.add(f));
        } else if (kl === "params" || kl === "searchparams" || kl === "query") {
          const res = tables.extractPayloadKeys(prop.value, objEnv, objScope);
          res.bodyFields.forEach((f) => queryFields.add(f));
        }
      }
    }

    consumeOptionObj(targetObj, activeEnv, activeScope);
    return { method, urlExpr, urlEnv, urlScope, baseURL, fields, queryFields };
  }

  function collectUrlSearchVarKeys(rawNode, scope, outSet, depth = 0) {
    if (depth > 8 || !rawNode) return;
    const n = unwrapExpr(rawNode);
    if (!n) return;
    if (n.type === "Identifier") {
      const hasShadow = scope ? Boolean(scope.getBinding(n.name)?.path?.isVariableDeclarator() && (tables.varDefCounts.get(n.name) || 0) > 1) : false;
      if (!hasShadow && tables.urlSearchVars.has(n.name)) {
        tables.urlSearchVars.get(n.name).forEach((k) => outSet.add(k));
        return;
      }
      const b = scope ? scope.getBinding(n.name) : null;
      if (b && b.path && b.path.isVariableDeclarator() && b.path.node.init) {
        collectUrlSearchVarKeys(b.path.node.init, b.path.scope, outSet, depth + 1);
      } else if ((tables.varDefCounts.get(n.name) || 0) <= 1 && tables.uniqueVarInits.has(n.name)) {
        const u = tables.uniqueVarInits.get(n.name);
        collectUrlSearchVarKeys(u.node, u.scope, outSet, depth + 1);
      }
      return;
    }
    if (n.type === "CallExpression") {
      if (
        n.callee.type === "MemberExpression" &&
        !n.callee.computed &&
        getPropName(n.callee.property) === "toString"
      ) {
        collectUrlSearchVarKeys(n.callee.object, scope, outSet, depth + 1);
      }
      return;
    }
    if (n.type === "NewExpression" && n.callee.type === "Identifier" && n.callee.name === "URLSearchParams") {
      if (n.arguments[0]) {
        tables.extractPayloadKeys(n.arguments[0], null, scope).bodyFields.forEach((k) => outSet.add(k));
      }
      return;
    }
    if (n.type === "TemplateLiteral") {
      for (const expr of n.expressions || []) {
        collectUrlSearchVarKeys(expr, scope, outSet, depth + 1);
      }
      return;
    }
    if (n.type === "BinaryExpression" && n.operator === "+") {
      collectUrlSearchVarKeys(n.left, scope, outSet, depth + 1);
      collectUrlSearchVarKeys(n.right, scope, outSet, depth + 1);
    }
  }

  // 1) fetch(url, opts) or fetch(new Request(url, opts)) or const req = new Request(...); fetch(req)
  if (callee.type === "Identifier" && callee.name === "fetch") {
    let targetArg = unwrapExpr(args[0]);
    let optsArg = args[1];
    let targetScope = callScope;
    if (targetArg && targetArg.type === "Identifier") {
      const b = callScope ? callScope.getBinding(targetArg.name) : null;
      let initNode = null;
      let initScope = callScope;
      if (b && b.path && b.path.isVariableDeclarator() && b.path.node.init) {
        initNode = unwrapExpr(b.path.node.init);
        initScope = b.path.scope;
      } else if ((tables.varDefCounts.get(targetArg.name) || 0) <= 1 && tables.uniqueVarInits.has(targetArg.name)) {
        const u = tables.uniqueVarInits.get(targetArg.name);
        initNode = unwrapExpr(u.node);
        initScope = u.scope;
      }
      if (initNode && initNode.type === "NewExpression" && initNode.callee.type === "Identifier" && initNode.callee.name === "Request") {
        targetArg = unwrapExpr(initNode.arguments[0]);
        optsArg = initNode.arguments[1] || optsArg;
        targetScope = initScope;
      }
    } else if (
      targetArg &&
      targetArg.type === "NewExpression" &&
      targetArg.callee.type === "Identifier" &&
      targetArg.callee.name === "Request"
    ) {
      optsArg = targetArg.arguments[1] || optsArg;
      targetArg = targetArg.arguments[0];
    }
    const resolved = resolveExpr(targetArg, paramEnv, targetScope);
    const opts = extractFromOptionsObject(optsArg, paramEnv, targetScope);
    collectUrlSearchVarKeys(targetArg, targetScope, opts.queryFields);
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

  // 1b) $fetch / ofetch / useFetch / ky.create() / ofetch.create() direct calls
  if (
    callee.type === "Identifier" &&
    (callee.name === "$fetch" ||
      callee.name === "ofetch" ||
      callee.name === "useFetch" ||
      tables.optionsClientInstances.has(callee.name))
  ) {
    const inst = tables.optionsClientInstances.get(callee.name);
    const resolved = resolveExpr(args[0], paramEnv, callScope);
    const opts = extractFromOptionsObject(args[1], paramEnv, callScope);
    collectUrlSearchVarKeys(args[0], callScope, opts.queryFields);
    return {
      isSink: true,
      calleeName: callee.name,
      resolved,
      targetArg: args[0],
      method: opts.method || "GET",
      baseURL: opts.baseURL || (inst ? inst.baseURL : ""),
      fields: opts.fields,
      queryFields: opts.queryFields,
      payloadArg: null,
    };
  }

  // 2) axios(cfg) or axios(url, cfg) — including store-hosted axiosInstance (`const o = t().axiosInstance; o(cfg)`)
  const directAxios = resolveAxiosCallee(callee, callScope);
  if (directAxios) {
    const base = directAxios.baseURL;
    const firstArg = unwrapExpr(args[0]);
    const cfgOpts = extractFromOptionsObject(firstArg);
    if (cfgOpts.urlExpr) {
      collectUrlSearchVarKeys(cfgOpts.urlExpr, cfgOpts.urlScope || callScope, cfgOpts.queryFields);
      return {
        isSink: true,
        calleeName: callee.name,
        resolved: resolveExpr(cfgOpts.urlExpr, cfgOpts.urlEnv, cfgOpts.urlScope),
        targetArg: cfgOpts.urlExpr,
        method: cfgOpts.method || "GET",
        baseURL: cfgOpts.baseURL || base,
        fields: cfgOpts.fields,
        queryFields: cfgOpts.queryFields,
        payloadArg: null,
      };
    }
    const opts = extractFromOptionsObject(args[1]);
    collectUrlSearchVarKeys(args[0], callScope, opts.queryFields);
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
      tables.extractPayloadKeys(args[1], paramEnv, callScope).bodyFields.forEach((f) => fields.add(f));
    }
    const cfgIdx = hasBody ? 2 : 1;
    const opts = extractFromOptionsObject(args[cfgIdx]);
    opts.fields.forEach((f) => fields.add(f));
    opts.queryFields.forEach((f) => queryFields.add(f));
    collectUrlSearchVarKeys(args[0], callScope, queryFields);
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
    const ownerChain = chain.slice(0, -1).join(".");
    const rootAxios = callee.type === "MemberExpression" ? resolveAxiosCallee(callee.object, callScope) : null;
    const optClient = tables.optionsClientInstances.get(root);
    const isClientRoot =
      root === "axios" ||
      root === "ky" ||
      root === "superagent" ||
      root === "got" ||
      root === "ofetch" ||
      root === "$fetch" ||
      Boolean(optClient) ||
      tables.axiosInstances.has(root) ||
      ownerChain === "this.http" ||
      ownerChain === "this.httpClient" ||
      ownerChain === "this.$http" ||
      ownerChain === "this.axios" ||
      ownerChain === "this.$axios" ||
      ownerChain === "this.api";

    if ((rootAxios || isClientRoot || tailLower === "request") && (HTTP_METHODS.has(tailLower) || tailLower === "request")) {
      const base = (rootAxios && rootAxios.baseURL) || tables.axiosInstances.get(root) || (optClient && optClient.baseURL) || "";
      const a0 = unwrapExpr(args[0]);
      if (
        tailLower === "request" &&
        ((a0 && a0.type === "ObjectExpression") ||
          (a0 && a0.type === "Identifier" && tables.objectExprNodes.has(a0.name)))
      ) {
        const opts = extractFromOptionsObject(a0);
        collectUrlSearchVarKeys(opts.urlExpr, opts.urlScope || callScope, opts.queryFields);
        return {
          isSink: true,
          calleeName: chain.join("."),
          resolved: resolveExpr(opts.urlExpr, opts.urlEnv, opts.urlScope),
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
      const isOptionsAsSecondArg =
        root === "ky" ||
        root === "got" ||
        root === "ofetch" ||
        root === "$fetch" ||
        Boolean(optClient);
      const fields = new Set();
      const queryFields = new Set();
      const payloadArg = !isOptionsAsSecondArg && hasBody ? args[1] : null;
      if (payloadArg) {
        tables.extractPayloadKeys(payloadArg, paramEnv, callScope).bodyFields.forEach((f) => fields.add(f));
      }
      const cfgIdx = isOptionsAsSecondArg ? 1 : (hasBody ? 2 : 1);
      const opts = extractFromOptionsObject(args[cfgIdx]);
      opts.fields.forEach((f) => fields.add(f));
      opts.queryFields.forEach((f) => queryFields.add(f));
      collectUrlSearchVarKeys(args[0], callScope, queryFields);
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
            resolved: resolveExpr(opts.urlExpr, opts.urlEnv, opts.urlScope),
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
          const res = tables.extractPayloadKeys(args[1], paramEnv, callScope);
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
          tables.extractPayloadKeys(sArg, paramEnv, callScope).bodyFields.forEach((f) => fields.add(f));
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
        tables.extractPayloadKeys(args[1], paramEnv, callScope).bodyFields.forEach((f) => fields.add(f));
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
    const cfgOpts = extractFromOptionsObject(args[0], paramEnv, callScope, false);
    if (cfgOpts.urlExpr && cfgOpts.baseURL && /^(?:https?:\/\/|\/)/i.test(cfgOpts.baseURL)) {
      return {
        isSink: true,
        calleeName: chain ? chain.join(".") : callee.name || "httpClient",
        resolved: resolveExpr(cfgOpts.urlExpr, cfgOpts.urlEnv, cfgOpts.urlScope),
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

function functionKeyForFnPath(fnPath, fnKeyByFnNode) {
  if (!fnPath) return null;
  const n = fnPath.node;
  if (fnKeyByFnNode && fnKeyByFnNode.has(n)) {
    return fnKeyByFnNode.get(n);
  }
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

function enclosingNamedFunction(path, fnKeyByFnNode) {
  let fnPath = path.getFunctionParent();
  while (fnPath) {
    const k = functionKeyForFnPath(fnPath, fnKeyByFnNode);
    if (k) return { key: k, fnPath };
    fnPath = fnPath.getFunctionParent();
  }
  return { key: null, fnPath: null };
}

function analyzeJs(input) {
  const code = typeof input.code === "string" ? input.code : "";
  const maxStringRefs = typeof input.maxStringRefs === "number" ? input.maxStringRefs : 2000;
  const knownPrefixes = normalizeKnownPrefixes(input.knownPrefixes);
  const ast = parseSource(code);
  const tables = collectSymbolTables(ast);

  const refs = [];
  const refsByKey = new Map();
  const sinkStringOffsets = new Set();
  const resolvedSinkOffsets = new Set();
  const strings = [];
  const seenStrings = new Set();
  const sastHints = [];
  const seenSastKeys = new Set();
  const MAX_SAST_HINTS = 200;
  const MAX_UNRESOLVED_SINKS = 30;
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

  function joinRoutePath(parent, child) {
    const c = String(child || "").trim();
    if (!c || c === "*") return "";
    if (c.startsWith("/") || /^https?:\/\//i.test(c)) return c;
    const p = String(parent || "").trim();
    if (!p) return c.startsWith("/") ? c : `/${c}`;
    if (p === "/") return `/${c.replace(/^\/+/, "")}`;
    return `${p.replace(/\/+$/, "")}/${c.replace(/^\/+/, "")}`;
  }

  const visitedRouterObjs = new WeakSet();

  function emitRouterPathString(rawPath, locNode) {
    if (!rawPath || !looksLikeEndpointString(rawPath)) return;
    const loc = locFromNode(locNode, code);
    const key = `${rawPath}@${loc.line}:${loc.col}`;
    if (seenStrings.has(key)) return;
    seenStrings.add(key);
    strings.push({
      ref_kind: "STRING",
      method: "GET",
      raw_target: rawPath,
      base_url: "",
      fields: [],
      query_fields: parseQueryKeys(rawPath),
      callee: "router-nested",
      confidence: "medium",
      ...loc,
    });
  }

  function emitManifestRoute(rawPath, locNode) {
    if (typeof rawPath !== "string") return;
    const s = rawPath.trim();
    if (s.length < 2 || s.length > 300 || !s.startsWith("/") || s.startsWith("//")) return;
    if (/[\s\r\n\t"'<>\\`]/.test(s)) return;
    if (/^\/[a-zA-Z]$/.test(s) || /^\/(?:_app|_error|_document)(?:$|\/)/.test(s)) return;
    if (/\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot)(?:\?|$)/i.test(s)) return;
    const loc = locFromNode(locNode, code);
    const key = `${s}@${loc.line}:${loc.col}`;
    if (seenStrings.has(key)) return;
    seenStrings.add(key);
    strings.push({
      ref_kind: "STRING",
      method: "GET",
      raw_target: s,
      base_url: "",
      fields: [],
      query_fields: parseQueryKeys(s),
      callee: "next[buildManifest]",
      confidence: "medium",
      ...loc,
    });
  }

  function collectNestedRoutes(objNode, parentPrefix = "", depth = 0) {
    if (!objNode || objNode.type !== "ObjectExpression" || depth > 6) return;
    if (visitedRouterObjs.has(objNode)) return;

    let pathProp = null;
    let childrenProp = null;
    for (const prop of objNode.properties || []) {
      if (prop.type !== "ObjectProperty") continue;
      const k = getPropName(prop.key);
      if (k === "path") pathProp = prop;
      else if (k === "children") childrenProp = prop;
    }
    if (!pathProp && !childrenProp) return;
    visitedRouterObjs.add(objNode);

    let curPrefix = parentPrefix;
    if (pathProp) {
      const pv = unwrapExpr(pathProp.value);
      if (pv && pv.type === "StringLiteral") {
        const combined = joinRoutePath(parentPrefix, pv.value);
        if (combined) {
          curPrefix = combined;
          if (depth > 0) emitRouterPathString(combined, pv);
        }
      }
    }

    if (childrenProp) {
      const cv = unwrapExpr(childrenProp.value);
      if (cv && cv.type === "ArrayExpression") {
        for (const el of cv.elements || []) {
          const elU = unwrapExpr(el);
          if (elU && elU.type === "ObjectExpression") {
            collectNestedRoutes(elU, curPrefix, depth + 1);
          }
        }
      }
    }
  }

  const directSinks = [];
  const callSitesByCallee = new Map();

  traverse(ast, {
    CallExpression(path) {
      const enc = enclosingNamedFunction(path, tables.fnKeyByFnNode);
      const parentFnName = enc.key;
      const scopeRoot = enc.fnPath ? enc.fnPath.node.body : ast.program;

      const sink = analyzeSinkCall(path.node, tables, null, scopeRoot, path.scope);
      if (sink.isSink) {
        let chainPath = path;
        for (let step = 0; step < 5; step++) {
          if (
            !chainPath.parentPath ||
            !chainPath.parentPath.isMemberExpression() ||
            !chainPath.parentPath.parentPath ||
            !chainPath.parentPath.parentPath.isCallExpression()
          ) {
            break;
          }
          const chCall = chainPath.parentPath.parentPath.node;
          const chProp = getPropName(chainPath.parentPath.node.property);
          if (chProp === "send" && chCall.arguments[0]) {
            tables
              .extractPayloadKeys(chCall.arguments[0], null, chainPath.parentPath.parentPath.scope)
              .bodyFields.forEach((f) => sink.fields.add(f));
          } else if (chProp === "query" && chCall.arguments[0]) {
            tables
              .extractPayloadKeys(chCall.arguments[0], null, chainPath.parentPath.parentPath.scope)
              .bodyFields.forEach((f) => sink.queryFields.add(f));
          }
          chainPath = chainPath.parentPath.parentPath;
        }
        markTargetStrings(sink.targetArg);
        directSinks.push({
          callNode: path.node,
          parentFnName,
          scopeRoot,
          callScope: path.scope,
          sink,
        });
      }

      // Register call sites for:
      // 1) Bound closure factory instance methods (`c1.submit(...)`, `jae.upload(...)`)
      // 2) Enclosing-object CallExpression.prop (`t().request(...)`, `t().uploadFile(...)`)
      // 3) Direct identifiers (`foo()`) and member methods (`userApi.getProfile()` / `svc.cancel()`)
      const callee = unwrapExpr(path.node.callee);
      const candidateSites = [];
      let matchedSpecialized = false;

      if (callee && callee.type === "Identifier" && tables.functions.has(callee.name)) {
        candidateSites.push({ key: callee.name, preBindings: null });
      } else if (callee && callee.type === "MemberExpression" && !callee.computed) {
        const propName = getPropName(callee.property);
        const objU = unwrapExpr(callee.object);

        if (objU && objU.type === "Identifier" && propName) {
          const binding = path.scope.getBinding(objU.name);
          let inst =
            binding && binding.path && binding.path.isVariableDeclarator()
              ? tables.factoryInstanceByDecl.get(binding.path.node)
              : null;
          if (!inst && !binding && (tables.varDefCounts.get(objU.name) || 0) <= 1) {
            inst = tables.factoryInstances.get(objU.name) || null;
          }
          if (inst && inst.factory.methods.has(propName)) {
            candidateSites.push({
              key: inst.factory.methods.get(propName),
              preBindings: inst.capturedBindings,
            });
            matchedSpecialized = true;
          }
        }

        if (!matchedSpecialized && objU && objU.type === "CallExpression" && propName) {
          let anc = path.parentPath;
          while (anc) {
            if (anc.isObjectExpression()) {
              const objMethods = tables.objectLiteralMethods.get(anc.node);
              if (objMethods && objMethods.has(propName)) {
                candidateSites.push({
                  key: objMethods.get(propName),
                  preBindings: null,
                });
                matchedSpecialized = true;
                break;
              }
            }
            anc = anc.parentPath;
          }
        }

        if (!matchedSpecialized) {
          const chain = getMemberChain(callee);
          if (chain && chain.length >= 2) {
            const full = chain.join(".");
            const tail = chain[chain.length - 1];
            const isGeneric = GENERIC_METHOD_NAMES.has(tail.toLowerCase());
            if (tables.functions.has(full)) {
              candidateSites.push({ key: full, preBindings: null });
            } else if (!isGeneric && tables.functions.has(tail) && (tables.functionDefCounts.get(tail) || 0) <= 1) {
              candidateSites.push({ key: tail, preBindings: null });
            } else if (!isGeneric) {
              // Match ClassName.method via suffix only for explicit non-generic class methods (`svc.cancel()`)
              for (const fnKey of tables.classMethodKeys) {
                if (fnKey.endsWith(`.${tail}`)) {
                  candidateSites.push({ key: fnKey, preBindings: null });
                }
              }
            }
          }
        }
      }

      for (const cs of candidateSites) {
        if (!callSitesByCallee.has(cs.key)) callSitesByCallee.set(cs.key, []);
        callSitesByCallee.get(cs.key).push({
          callNode: path.node,
          parentFnName,
          scopeRoot,
          callScope: path.scope,
          preBindings: cs.preBindings,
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
          } else if (fullChain === "location.assign" || fullChain === "location.replace" || fullChain === "window.location.assign" || fullChain === "window.location.replace" || fullChain === "window.open") {
            if (callArgs[0] && !isPureLiteral(callArgs[0])) {
              const snip = makeSnippet(code, callArgs[0]);
              const sev = REDIRECT_SOURCE_RE.test(snip) ? "high" : "medium";
              addSastHint(path.node, "open_redirect_sink", sev, `동적 내비게이션/리다이렉트: ${fullChain}()`, "URL 파라미터나 사용자 입력이 목적지 URL로 전달되면 Open Redirect가 발생할 수 있습니다.");
            }
            const navEv = callArgs[0] ? tables.evalSimpleExpr(callArgs[0], path.scope) : null;
            if (navEv && navEv.value && looksLikeEndpointString(navEv.value)) {
              markTargetStrings(callArgs[0]);
              emitSinkRef(
                {
                  resolved: navEv,
                  method: "GET",
                  baseURL: "",
                  fields: new Set(),
                  queryFields: new Set(),
                  calleeName: fullChain,
                },
                path.node,
                [],
                "medium",
                path.node.start
              );
            }
          } else if ((fullChain === "localStorage.setItem" || fullChain === "sessionStorage.setItem") && callArgs[0]) {
            const kNode = unwrapExpr(callArgs[0]);
            if (kNode && kNode.type === "StringLiteral" && TOKEN_KEY_RE.test(kNode.value)) {
              addSastHint(path.node, "token_storage", "medium", `브라우저 스토리지 인증/토큰 저장: ${fullChain}("${kNode.value}")`, "XSS 발생 시 localStorage/sessionStorage에 저장된 토큰이 탈취될 수 있습니다.");
            }
          } else if (tailProp === "html" && callArgs[0] && !isPureLiteral(callArgs[0]) && callee.object && callee.object.type === "CallExpression" && callee.object.callee && callee.object.callee.name === "$") {
            addSastHint(path.node, "dom_xss_sink", "medium", "jQuery .html() 동적 DOM 삽입", "사용자 입력이 $(...).html()에 전달되면 DOM XSS가 발생할 수 있습니다.");
          }
        }
        if ((tailProp === "attr" || tailProp === "prop") && callArgs.length >= 2) {
          const arg0 = unwrapExpr(callArgs[0]);
          if (arg0 && arg0.type === "StringLiteral" && arg0.value.toLowerCase() === "action") {
            const actEv = tables.evalSimpleExpr(callArgs[1], path.scope);
            if (actEv && actEv.value && looksLikeEndpointString(actEv.value)) {
              markTargetStrings(callArgs[1]);
              emitSinkRef(
                {
                  refKind: actEv.dynamic ? "TEMPLATE" : "FORM",
                  resolved: actEv,
                  method: "POST",
                  baseURL: "",
                  fields: new Set(),
                  queryFields: new Set(),
                  calleeName: `$.${tailProp}(action)`,
                },
                path.node,
                [],
                "high",
                path.node.start
              );
            }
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
          } else if (full === "location.href" || full === "window.location.href" || full === "document.location.href" || full === "window.location" || full === "document.location") {
            if (!isPureLiteral(right)) {
              const snip = makeSnippet(code, right);
              const sev = REDIRECT_SOURCE_RE.test(snip) ? "high" : "medium";
              addSastHint(path.node, "open_redirect_sink", sev, `동적 리다이렉트 대입: ${full}`, "외부 입력이 location 대입으로 흐르면 Open Redirect / javascript: XSS 위험이 있습니다.");
            }
            const locEv = tables.evalSimpleExpr(right, path.scope);
            if (locEv && locEv.value && looksLikeEndpointString(locEv.value)) {
              markTargetStrings(right);
              emitSinkRef(
                {
                  resolved: locEv,
                  method: "GET",
                  baseURL: "",
                  fields: new Set(),
                  queryFields: new Set(),
                  calleeName: full,
                },
                path.node,
                [],
                "medium",
                path.node.start
              );
            }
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
        if (!left.computed && prop === "action") {
          const ev = tables.evalSimpleExpr(right, path.scope);
          if (ev && ev.value && looksLikeEndpointString(ev.value)) {
            markTargetStrings(right);
            emitSinkRef(
              {
                refKind: ev.dynamic ? "TEMPLATE" : "FORM",
                resolved: ev,
                method: "POST",
                baseURL: "",
                fields: new Set(),
                queryFields: new Set(),
                calleeName: "*.action=",
              },
              path.node,
              [],
              "high",
              path.node.start
            );
          }
        }
      } else if (left.type === "Identifier" && left.name === "location") {
        if (!isPureLiteral(right)) {
          const snip = makeSnippet(code, right);
          const sev = REDIRECT_SOURCE_RE.test(snip) ? "high" : "medium";
          addSastHint(path.node, "open_redirect_sink", sev, "동적 location 대입", "Open Redirect 가능성을 점검하세요.");
        }
        const locEv = tables.evalSimpleExpr(right, path.scope);
        if (locEv && locEv.value && looksLikeEndpointString(locEv.value)) {
          markTargetStrings(right);
          emitSinkRef(
            {
              resolved: locEv,
              method: "GET",
              baseURL: "",
              fields: new Set(),
              queryFields: new Set(),
              calleeName: "location",
            },
            path.node,
            [],
            "medium",
            path.node.start
          );
        }
      }
    },
    NewExpression(path) {
      const c = unwrapExpr(path.node.callee);
      if (c && c.type === "Identifier" && c.name === "Function") {
        addSastHint(path.node, "code_eval_sink", "high", "동적 new Function() 생성", "문자열을 코드로 컴파일하는 싱크입니다.");
      } else if (c && c.type === "Identifier" && (c.name === "WebSocket" || c.name === "EventSource") && path.node.arguments[0]) {
        const ev = tables.evalSimpleExpr(path.node.arguments[0], path.scope);
        if (ev && ev.value && (/^wss?:\/\//i.test(ev.value) || looksLikeEndpointString(ev.value))) {
          markTargetStrings(path.node.arguments[0]);
          emitSinkRef(
            {
              resolved: ev,
              method: "GET",
              baseURL: "",
              fields: new Set(),
              queryFields: new Set(),
              calleeName: `new ${c.name}`,
            },
            path.node,
            [],
            "high",
            path.node.start
          );
        }
      }
    },
    ObjectExpression(path) {
      collectNestedRoutes(path.node, "", 0);
      const props = path.node.properties || [];
      let hasSortedPages = false;
      for (const prop of props) {
        if (prop.type !== "ObjectProperty") continue;
        if (getPropName(prop.key) === "sortedPages") {
          const arr = unwrapExpr(prop.value);
          if (arr && arr.type === "ArrayExpression") {
            hasSortedPages = true;
            for (const el of arr.elements || []) {
              const u = unwrapExpr(el);
              if (u && u.type === "StringLiteral") {
                emitManifestRoute(u.value, u);
              }
            }
          }
        }
      }
      if (hasSortedPages) {
        for (const prop of props) {
          if (prop.type !== "ObjectProperty") continue;
          const kName = getPropName(prop.key);
          if (kName && kName.startsWith("/")) {
            emitManifestRoute(kName, prop.key);
          }
        }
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
      const isEndpoint = looksLikeEndpointString(val);
      const matchedOrigin = !isEndpoint ? matchKnownPrefix(val, knownPrefixes) : null;
      if (!isEndpoint && !matchedOrigin) return;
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
      if (maxStringRefs > 0 && strings.length >= maxStringRefs) {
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
        base_url: matchedOrigin || "",
        fields: [],
        query_fields: parseQueryKeys(val),
        callee: matchedOrigin ? "prefix-match" : "",
        confidence: matchedOrigin ? "medium" : "low",
        ...loc,
      });
    },
  });

  function emitSinkRef(sinkInfo, nodeForLoc, callerFields = [], confidence = "high", sinkCallStart = null) {
    if (!sinkInfo.resolved || !sinkInfo.resolved.value) return null;
    const rawTarget = sinkInfo.resolved.value.trim();
    if (!rawTarget || rawTarget.startsWith("${")) {
      if (!sinkInfo.baseURL) return null;
    }
    if (typeof sinkCallStart === "number") {
      resolvedSinkOffsets.add(sinkCallStart);
    }
    const kind = sinkInfo.refKind || (sinkInfo.resolved.dynamic ? "TEMPLATE" : "CALL");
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
    const { sink, callNode, parentFnName, scopeRoot, callScope } = item;
    let directRef = null;
    if (sink.resolved && sink.resolved.value && !sink.resolved.value.startsWith("${")) {
      directRef = emitSinkRef(sink, callNode, [], "high", callNode.start);
    }
    if (parentFnName && tables.functions.has(parentFnName)) {
      const fnDef = tables.functions.get(parentFnName);
      if (!wrapperInfos.has(parentFnName)) wrapperInfos.set(parentFnName, []);
      wrapperInfos.get(parentFnName).push({
        fnDef,
        sinkCallNode: callNode,
        scopeRoot,
        callScope,
        sink,
        directRef,
      });
    }
  }

  const MAX_HOPS = 6;
  const MAX_BFS_TASKS = 8000;
  let bfsTasksProcessed = 0;
  const propagatedCallers = new Set();
  const supersededDirectRefs = new Set();
  let frontier = [];
  let frameSeq = 0;

  function buildSinkEnvFromChain(siteChain) {
    // siteChain: [innermostSite (hop 1 -> sinkFn), ..., outermostSite (hop k -> wrapper)]
    let curEnv = null;
    for (let idx = siteChain.length - 1; idx >= 0; idx--) {
      const step = siteChain[idx];
      const nextMap = new Map();
      if (step.preBindings) {
        for (const [pk, pv] of step.preBindings.entries()) {
          nextMap.set(pk, pv);
        }
      }
      const params = step.fnDef.params || [];
      const defaults = step.fnDef.paramDefaults || [];
      const callArgs = step.site.callNode.arguments || [];
      for (let i = 0; i < params.length; i++) {
        const pName = params[i];
        const argNode = unwrapExpr(callArgs[i]) || unwrapExpr(defaults[i]);
        if (!argNode) continue;
        nextMap.set(pName, {
          node: argNode,
          env: curEnv,
          scope: step.site.callScope || null,
        });
      }
      curEnv = { id: ++frameSeq, map: nextMap };
    }
    return curEnv;
  }

  function extractWrapperArgFields(rawArgNode, outerEnv, outerScope) {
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
            tables.extractPayloadKeys(prop.value, outerEnv, outerScope).bodyFields.forEach((f) => out.add(f));
          } else if (!WRAPPER_CONFIG_KEYS.has(kl)) {
            const k = getPropName(prop.key);
            if (k) out.add(k);
          }
        }
        return Array.from(out);
      }
    }
    return Array.from(tables.extractPayloadKeys(node, outerEnv, outerScope).bodyFields);
  }

  function isSafeWrapperFn(fnName, fnDef) {
    if (!fnName || !fnDef) return false;
    const isFactoryMethod = tables.factoryFnKeySet.has(fnName);
    if (!isFactoryMethod && (fnDef.params || []).length === 0) return false;
    // Colliding minified local helper names (e.g. `function o(){}` in 50 components) explode BFS falsely
    if (!isFactoryMethod && !fnName.startsWith("__objprop__") && (tables.functionDefCounts.get(fnName) || 0) > 2) {
      return false;
    }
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
          siteChain: [{ fnDef: entry.fnDef, site, preBindings: site.preBindings || null }],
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
      const { hop, fnName, entry, site, siteChain, emittedRef, visitedFns } = task;
      const visitKey = `${fnName}@${site.callNode.start}:${entry.sinkCallNode.start}:${hop}`;
      if (propagatedCallers.has(visitKey)) continue;
      propagatedCallers.add(visitKey);

      const sinkEnv = buildSinkEnvFromChain(siteChain);
      const callArgs = site.callNode.arguments || [];
      const extraCallerFields = new Set();

      // For outermost step, also extract payload keys passed to wrapper call arguments
      for (const argNode of callArgs) {
        for (const fk of extractWrapperArgFields(argNode, null, site.callScope || null)) {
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
        const reEvaluated = analyzeSinkCall(
          entry.sinkCallNode,
          tables,
          sinkEnv,
          entry.scopeRoot,
          entry.callScope
        );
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
            hop === 1 ? "high" : "medium",
            entry.sinkCallNode.start
          );
          if (currentEmitted && entry.directRef && entry.directRef.ref_kind === "TEMPLATE") {
            const rawDirectPath = String(entry.directRef.raw_target || "").split("?")[0];
            const resolvedPath = String(reEvaluated.resolved.value || "").split("?")[0];
            const hasNonSegmentPlaceholder = /(?:^|[^/])\$\{/.test(rawDirectPath);
            const addedPathSegments =
              resolvedPath.split("/").length > rawDirectPath.split("/").length;
            if (hasNonSegmentPlaceholder || addedPathSegments) {
              supersededDirectRefs.add(entry.directRef);
            }
          }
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
                entry,
                site: upperSite,
                siteChain: [
                  ...siteChain,
                  { fnDef: upperFnDef, site: upperSite, preBindings: upperSite.preBindings || null },
                ],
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

  const unresolvedSinks = [];
  const seenUnresolved = new Set();
  for (const item of directSinks) {
    if (unresolvedSinks.length >= MAX_UNRESOLVED_SINKS) break;
    const { sink, callNode } = item;
    if (typeof callNode.start === "number" && resolvedSinkOffsets.has(callNode.start)) {
      continue;
    }
    const loc = locFromNode(callNode, code);
    if (seenUnresolved.has(loc.start_offset)) continue;
    seenUnresolved.add(loc.start_offset);
    unresolvedSinks.push({
      callee: sink.calleeName || "http",
      method: sink.method || "GET",
      ...loc,
    });
  }

  const finalRefs = refs.filter((r) => !supersededDirectRefs.has(r));
  const finalStrings = strings.filter((s) => !sinkStringOffsets.has(s.start_offset));

  return {
    refs: finalRefs,
    strings: finalStrings,
    sast_hints: sastHints,
    unresolved_sinks: unresolvedSinks,
    stats: {
      ref_count: finalRefs.length,
      string_count: finalStrings.length,
      sast_count: sastHints.length,
      unresolved_sink_count: unresolvedSinks.length,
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
