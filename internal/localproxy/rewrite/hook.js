(function () {
  var guardKey = Symbol.for("__lp_init__");
  if (window[guardKey]) return;
  Object.defineProperty(window, guardKey, { value: true, enumerable: false, configurable: false });

  var primary = (window.__LP_PRIMARY__ || "").replace(/\/+$/, "");
  var localBase = (window.__LP_BASE__ || window.location.origin).replace(/\/+$/, "");
  var originMap = window.__LP_MAP__ || {};
  var localOrigin = window.location.origin;
  var baseURL = null;
  try {
    baseURL = new URL(localBase);
  } catch (_) {
    baseURL = window.location;
  }
  var baseScheme = baseURL.protocol || window.location.protocol;
  var baseHostname = (baseURL.hostname || window.location.hostname).toLowerCase();
  var baseHost = (baseURL.host || window.location.host).toLowerCase();

  try {
    delete window.__LP_PRIMARY__;
    delete window.__LP_BASE__;
    delete window.__LP_MAP__;
    if (document.currentScript) {
      var prev = document.currentScript.previousSibling;
      if (prev && prev.tagName === "SCRIPT" && !prev.src && prev.textContent.indexOf("__LP_PRIMARY__") !== -1) {
        prev.remove();
      }
      document.currentScript.remove();
    }
  } catch (_) {}

  var origToString = Function.prototype.toString;
  var masked = new WeakMap();
  function maskNative(fn, origFn) {
    if (typeof fn === "function" && typeof origFn === "function") {
      try {
        masked.set(fn, origToString.call(origFn));
      } catch (_) {}
    }
    return fn;
  }
  var wrappedToString = function toString() {
    if (masked.has(this)) {
      return masked.get(this);
    }
    return origToString.apply(this, arguments);
  };
  maskNative(wrappedToString, origToString);
  try {
    Object.defineProperty(Function.prototype, "toString", {
      value: wrappedToString,
      writable: true,
      configurable: true,
      enumerable: false,
    });
  } catch (_) {}

  function localOriginForID(id) {
    if (!id) return localBase;
    return baseScheme + "//" + id + "." + baseHost;
  }

  function isLoopbackHost(hostname) {
    var hn = (hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
    return hn === "localhost" || hn === "127.0.0.1" || hn === "::1" || hn === "0.0.0.0";
  }

  function matchLocalID(originStr) {
    try {
      var u = new URL(originStr);
      var hn = u.hostname.toLowerCase();
      if (hn === baseHostname) return "";
      var suffix = "." + baseHostname;
      if (hn.length > suffix.length && hn.slice(-suffix.length) === suffix) {
        var sub = hn.slice(0, -suffix.length);
        if (sub && sub.indexOf(".") === -1) return sub;
      }
    } catch (_) {}
    return null;
  }

  function registerOrigin(origin) {
    if (originMap[origin]) return originMap[origin];
    try {
      var xhr = new XMLHttpRequest();
      xhr.open("GET", "/__localproxy__/register?origin=" + encodeURIComponent(origin), false);
      xhr.send(null);
      if (xhr.status === 200 && xhr.responseText) {
        var data = JSON.parse(xhr.responseText);
        if (data.id) {
          originMap[origin] = data.id;
          return data.id;
        }
      }
    } catch (_) {}
    return null;
  }

  function lookupOriginByID(id) {
    if (!id) return primary || null;
    for (var k in originMap) {
      if (Object.prototype.hasOwnProperty.call(originMap, k) && originMap[k] === id) {
        return k;
      }
    }
    try {
      var xhr = new XMLHttpRequest();
      xhr.open("GET", "/__localproxy__/lookup?id=" + encodeURIComponent(id), false);
      xhr.send(null);
      if (xhr.status === 200 && xhr.responseText) {
        var data = JSON.parse(xhr.responseText);
        if (data.origin) {
          originMap[data.origin] = id;
          return data.origin;
        }
      }
    } catch (_) {}
    return null;
  }

  function rewriteURL(raw) {
    if (typeof raw !== "string") return raw;
    var trimmed = raw.trim();
    if (!trimmed || trimmed.charAt(0) === "#") return raw;
    if (/^(data|blob|mailto|javascript|about|tel):/i.test(trimmed)) return raw;
    if (/^\/__localproxy__\//.test(trimmed)) return raw;

    var url;
    try {
      if (trimmed.indexOf("//") === 0) {
        url = new URL("https:" + trimmed);
      } else {
        url = new URL(trimmed, window.location.href);
      }
    } catch (_) {
      return raw;
    }

    if (url.origin === localOrigin) return raw;
    var matchedID = matchLocalID(url.origin);
    if (matchedID !== null) {
      var expectedOrigin = localOriginForID(matchedID);
      if (url.origin !== expectedOrigin) {
        return expectedOrigin + url.pathname + url.search + url.hash;
      }
      return raw;
    }
    if (isLoopbackHost(url.hostname)) return raw;

    if (url.protocol === "ws:" || url.protocol === "wss:") {
      var httpOrigin = (url.protocol === "wss:" ? "https://" : "http://") + url.host;
      var wsProto = baseScheme === "https:" ? "wss://" : "ws://";
      if (httpOrigin === primary) {
        return wsProto + baseHost + url.pathname + url.search;
      }
      var wsId = registerOrigin(httpOrigin);
      if (wsId) {
        return wsProto + wsId + "." + baseHost + url.pathname + url.search;
      }
      return raw;
    }

    if (url.protocol !== "http:" && url.protocol !== "https:") return raw;
    if (url.origin === primary) {
      return localBase + url.pathname + url.search + url.hash;
    }
    var id = registerOrigin(url.origin);
    if (id) {
      return localOriginForID(id) + url.pathname + url.search + url.hash;
    }
    return raw;
  }

  var origFetch = window.fetch;
  if (origFetch) {
    var wrappedFetch = function fetch(input, init) {
      if (typeof input === "string") {
        input = rewriteURL(input);
      } else if (input instanceof URL) {
        input = rewriteURL(input.toString());
      } else if (input && typeof input === "object" && input.url) {
        var next = rewriteURL(input.url);
        if (next !== input.url) {
          input = new Request(next, input);
        }
      }
      return origFetch.call(this, input, init);
    };
    window.fetch = maskNative(wrappedFetch, origFetch);
  }

  var origOpen = XMLHttpRequest.prototype.open;
  var wrappedOpen = function open(method, url) {
    var args = Array.prototype.slice.call(arguments);
    if (typeof url === "string") {
      args[1] = rewriteURL(url);
    }
    return origOpen.apply(this, args);
  };
  XMLHttpRequest.prototype.open = maskNative(wrappedOpen, origOpen);

  var OrigWS = window.WebSocket;
  if (OrigWS) {
    function WrappedWS(url, protocols) {
      var target = typeof url === "string" ? rewriteURL(url) : url;
      if (protocols !== undefined) {
        return new OrigWS(target, protocols);
      }
      return new OrigWS(target);
    }
    WrappedWS.prototype = OrigWS.prototype;
    WrappedWS.CONNECTING = OrigWS.CONNECTING;
    WrappedWS.OPEN = OrigWS.OPEN;
    WrappedWS.CLOSING = OrigWS.CLOSING;
    WrappedWS.CLOSED = OrigWS.CLOSED;
    window.WebSocket = maskNative(WrappedWS, OrigWS);
  }

  var OrigES = window.EventSource;
  if (OrigES) {
    function WrappedES(url, config) {
      var target = typeof url === "string" ? rewriteURL(url) : url;
      if (config !== undefined) {
        return new OrigES(target, config);
      }
      return new OrigES(target);
    }
    WrappedES.prototype = OrigES.prototype;
    WrappedES.CONNECTING = OrigES.CONNECTING;
    WrappedES.OPEN = OrigES.OPEN;
    WrappedES.CLOSED = OrigES.CLOSED;
    window.EventSource = maskNative(WrappedES, OrigES);
  }

  if (navigator && typeof navigator.sendBeacon === "function") {
    var origBeacon = navigator.sendBeacon;
    navigator.sendBeacon = maskNative(function sendBeacon(url, data) {
      var target = typeof url === "string" ? rewriteURL(url) : url;
      return origBeacon.call(this, target, data);
    }, origBeacon);
  }

  var origSetAttr = Element.prototype.setAttribute;
  var urlAttrNames = { src: true, href: true, poster: true, data: true, action: true };
  Element.prototype.setAttribute = maskNative(function setAttribute(name, value) {
    if (typeof name === "string") {
      var key = name.toLowerCase();
      if (key === "integrity" && (this.tagName === "SCRIPT" || this.tagName === "LINK")) {
        return;
      }
      if (typeof value === "string" && urlAttrNames[key] && !(key === "href" && this.tagName === "A")) {
        value = rewriteURL(value);
      }
    }
    return origSetAttr.call(this, name, value);
  }, origSetAttr);

  function hookURLProp(proto, prop) {
    if (!proto) return;
    var desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || !desc.set || !desc.configurable) return;
    var origSet = desc.set;
    var wrappedSet = maskNative(function (val) {
      if (typeof val === "string") {
        val = rewriteURL(val);
      }
      return origSet.call(this, val);
    }, origSet);
    Object.defineProperty(proto, prop, {
      get: desc.get,
      set: wrappedSet,
      enumerable: desc.enumerable,
      configurable: true,
    });
  }

  function stripIntegrityProp(proto) {
    if (!proto) return;
    var desc = Object.getOwnPropertyDescriptor(proto, "integrity");
    if (!desc || !desc.set || !desc.configurable) return;
    var wrappedSet = maskNative(function () {}, desc.set);
    Object.defineProperty(proto, "integrity", {
      get: desc.get,
      set: wrappedSet,
      enumerable: desc.enumerable,
      configurable: true,
    });
  }

  hookURLProp(window.HTMLScriptElement && HTMLScriptElement.prototype, "src");
  hookURLProp(window.HTMLImageElement && HTMLImageElement.prototype, "src");
  hookURLProp(window.HTMLLinkElement && HTMLLinkElement.prototype, "href");
  hookURLProp(window.HTMLIFrameElement && HTMLIFrameElement.prototype, "src");
  hookURLProp(window.HTMLSourceElement && HTMLSourceElement.prototype, "src");
  hookURLProp(window.HTMLMediaElement && HTMLMediaElement.prototype, "src");
  hookURLProp(window.HTMLVideoElement && HTMLVideoElement.prototype, "poster");
  stripIntegrityProp(window.HTMLScriptElement && HTMLScriptElement.prototype);
  stripIntegrityProp(window.HTMLLinkElement && HTMLLinkElement.prototype);

  var originKey = Symbol.for("__lp_origin__");
  var selfID = matchLocalID(localOrigin);
  var selfRealOrigin = selfID ? lookupOriginByID(selfID) : primary;
  var selfRealHostname = "";
  try {
    if (selfRealOrigin) {
      selfRealHostname = new URL(selfRealOrigin).hostname;
      Object.defineProperty(window, originKey, {
        value: selfRealOrigin,
        enumerable: false,
        configurable: false,
      });
    }
  } catch (_) {}

  function toRealURL(raw) {
    if (typeof raw !== "string" || !raw) return raw;
    try {
      var u = new URL(raw);
      var lid = matchLocalID(u.origin);
      if (lid !== null) {
        var realOrigin = lid === "" ? primary : lookupOriginByID(lid);
        if (realOrigin) {
          return realOrigin + u.pathname + u.search + u.hash;
        }
      }
    } catch (_) {}
    return raw;
  }

  function hookGetter(proto, prop, transform) {
    if (!proto) return;
    try {
      var desc = Object.getOwnPropertyDescriptor(proto, prop);
      if (!desc || typeof desc.get !== "function" || !desc.configurable) return;
      var origGet = desc.get;
      var wrappedGet = maskNative(function () {
        return transform.call(this, origGet.call(this));
      }, origGet);
      Object.defineProperty(proto, prop, {
        get: wrappedGet,
        set: desc.set,
        enumerable: desc.enumerable,
        configurable: true,
      });
    } catch (_) {}
  }

  if (selfRealOrigin) {
    hookGetter(window, "origin", function () {
      return selfRealOrigin;
    });
    if (typeof Window !== "undefined" && Window.prototype) {
      hookGetter(Window.prototype, "origin", function () {
        return selfRealOrigin;
      });
    }
  }

  if (typeof Document !== "undefined" && Document.prototype) {
    if (selfRealHostname) {
      hookGetter(Document.prototype, "domain", function () {
        return selfRealHostname;
      });
    }
    hookGetter(Document.prototype, "referrer", function (val) {
      return toRealURL(val);
    });
    hookGetter(Document.prototype, "URL", function (val) {
      return toRealURL(val);
    });
    hookGetter(Document.prototype, "documentURI", function (val) {
      return toRealURL(val);
    });
    try {
      var cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
      if (cookieDesc && typeof cookieDesc.set === "function" && cookieDesc.configurable) {
        var origCookieSet = cookieDesc.set;
        var wrappedCookieSet = maskNative(function (val) {
          if (typeof val === "string") {
            val = val.replace(/;\s*domain\s*=\s*[^;]*/gi, "");
            if (baseScheme !== "https:") {
              val = val.replace(/;\s*secure(?=\s*;|\s*$)/gi, "");
            }
          }
          return origCookieSet.call(this, val);
        }, origCookieSet);
        Object.defineProperty(Document.prototype, "cookie", {
          get: cookieDesc.get,
          set: wrappedCookieSet,
          enumerable: cookieDesc.enumerable,
          configurable: true,
        });
      }
    } catch (_) {}
  }

  function getRealLocationURL() {
    try {
      return new URL(toRealURL(window.location.href));
    } catch (_) {
      return window.location;
    }
  }

  function navigateReal(nextURL) {
    window.location.href = rewriteURL(nextURL);
  }

  var virtualLoc = {};
  Object.defineProperties(virtualLoc, {
    href: {
      enumerable: true,
      get: function () {
        return toRealURL(window.location.href);
      },
      set: function (val) {
        navigateReal(String(val));
      },
    },
    origin: {
      enumerable: true,
      get: function () {
        return getRealLocationURL().origin;
      },
    },
    protocol: {
      enumerable: true,
      get: function () {
        return getRealLocationURL().protocol;
      },
      set: function (val) {
        var u = getRealLocationURL();
        u.protocol = val;
        navigateReal(u.toString());
      },
    },
    host: {
      enumerable: true,
      get: function () {
        return getRealLocationURL().host;
      },
      set: function (val) {
        var u = getRealLocationURL();
        u.host = val;
        navigateReal(u.toString());
      },
    },
    hostname: {
      enumerable: true,
      get: function () {
        return getRealLocationURL().hostname;
      },
      set: function (val) {
        var u = getRealLocationURL();
        u.hostname = val;
        navigateReal(u.toString());
      },
    },
    port: {
      enumerable: true,
      get: function () {
        return getRealLocationURL().port;
      },
      set: function (val) {
        var u = getRealLocationURL();
        u.port = val;
        navigateReal(u.toString());
      },
    },
    pathname: {
      enumerable: true,
      get: function () {
        return getRealLocationURL().pathname;
      },
      set: function (val) {
        var u = getRealLocationURL();
        u.pathname = val;
        navigateReal(u.toString());
      },
    },
    search: {
      enumerable: true,
      get: function () {
        return getRealLocationURL().search;
      },
      set: function (val) {
        var u = getRealLocationURL();
        u.search = val;
        navigateReal(u.toString());
      },
    },
    hash: {
      enumerable: true,
      get: function () {
        return getRealLocationURL().hash;
      },
      set: function (val) {
        window.location.hash = val;
      },
    },
    ancestorOrigins: {
      enumerable: true,
      get: function () {
        return window.location.ancestorOrigins;
      },
    },
    assign: {
      enumerable: true,
      value: function assign(url) {
        window.location.assign(rewriteURL(String(url)));
      },
    },
    replace: {
      enumerable: true,
      value: function replace(url) {
        window.location.replace(rewriteURL(String(url)));
      },
    },
    reload: {
      enumerable: true,
      value: function reload(force) {
        window.location.reload(force);
      },
    },
    toString: {
      enumerable: true,
      value: function toString() {
        return toRealURL(window.location.href);
      },
    },
  });

  try {
    Object.defineProperty(window, "__lp_loc__", {
      value: virtualLoc,
      writable: false,
      enumerable: false,
      configurable: false,
    });
  } catch (_) {}

  var winProto = (typeof Window !== "undefined" && Window.prototype) || null;
  var origPostMessage = (winProto && typeof winProto.postMessage === "function")
    ? winProto.postMessage
    : window.postMessage;
  if (typeof origPostMessage === "function") {
    var wrappedPostMessage = function postMessage(message, targetOrigin, transfer) {
      var nextOrigin = targetOrigin;
      if (typeof targetOrigin === "string" && targetOrigin !== "*" && targetOrigin !== "/") {
        var normOrigin = targetOrigin.replace(/\/+$/, "");
        if (normOrigin === primary) {
          nextOrigin = localBase;
        } else if (matchLocalID(normOrigin) === null && /^https?:\/\//i.test(normOrigin)) {
          var targetID = registerOrigin(normOrigin);
          if (targetID) {
            nextOrigin = localOriginForID(targetID);
          }
        }
      }
      if (transfer !== undefined) {
        return origPostMessage.call(this, message, nextOrigin, transfer);
      }
      return origPostMessage.call(this, message, nextOrigin);
    };
    var maskedPostMessage = maskNative(wrappedPostMessage, origPostMessage);
    if (winProto && typeof winProto.postMessage === "function") {
      try {
        Object.defineProperty(winProto, "postMessage", {
          value: maskedPostMessage,
          writable: true,
          configurable: true,
          enumerable: true,
        });
      } catch (_) {
        window.postMessage = maskedPostMessage;
      }
    } else {
      window.postMessage = maskedPostMessage;
    }
  }

  var eventOriginCache = new WeakMap();
  if (typeof MessageEvent !== "undefined" && MessageEvent.prototype) {
    var originDesc = Object.getOwnPropertyDescriptor(MessageEvent.prototype, "origin");
    if (originDesc && typeof originDesc.get === "function" && originDesc.configurable) {
      var origOriginGet = originDesc.get;
      var wrappedOriginGet = maskNative(function () {
        if (eventOriginCache.has(this)) {
          return eventOriginCache.get(this);
        }
        var val = origOriginGet.call(this);
        var localID = matchLocalID(val);
        if (localID !== null) {
          var realOrigin = localID === "" ? primary : lookupOriginByID(localID);
          if (realOrigin) {
            eventOriginCache.set(this, realOrigin);
            return realOrigin;
          }
        }
        return val;
      }, origOriginGet);
      try {
        Object.defineProperty(MessageEvent.prototype, "origin", {
          get: wrappedOriginGet,
          set: originDesc.set,
          enumerable: originDesc.enumerable,
          configurable: true,
        });
      } catch (_) {}
    }
  }

  if (typeof History !== "undefined" && History.prototype) {
    ["pushState", "replaceState"].forEach(function (method) {
      var origFn = History.prototype[method];
      if (typeof origFn !== "function") return;
      var wrapped = maskNative(function (state, title, url) {
        if (typeof url === "string" && url) {
          url = rewriteURL(url);
        } else if (url && typeof URL !== "undefined" && url instanceof URL) {
          url = rewriteURL(url.toString());
        }
        return origFn.call(this, state, title, url);
      }, origFn);
      try {
        Object.defineProperty(History.prototype, method, {
          value: wrapped,
          writable: true,
          configurable: true,
          enumerable: true,
        });
      } catch (_) {}
    });
  }

  function rewriteDynamicJS(code) {
    if (typeof code !== "string" || code.indexOf("location") === -1) return code;
    return code
      .replace(/\b(window|document|self|globalThis)\s*\.\s*location\b/g, "(window.__lp_loc__||window.location)")
      .replace(/\b(window|document|self|globalThis)\s*\[\s*(['"])location\2\s*\]/g, "(window.__lp_loc__||window.location)")
      .replace(/(^|[^.\w$])location(?=\s*\.\s*(?:href|origin|protocol|host|hostname|port|pathname|search|hash|assign|replace|reload|toString|ancestorOrigins)\b)/g, "$1(window.__lp_loc__||location)");
  }

  var OrigFunction = window.Function;
  if (typeof OrigFunction === "function") {
    var WrappedFunction = function Function() {
      var args = Array.prototype.slice.call(arguments);
      if (args.length > 0 && typeof args[args.length - 1] === "string") {
        args[args.length - 1] = rewriteDynamicJS(args[args.length - 1]);
      }
      return OrigFunction.apply(this, args);
    };
    WrappedFunction.prototype = OrigFunction.prototype;
    try {
      Object.defineProperty(WrappedFunction, "length", { value: OrigFunction.length, configurable: true });
      Object.defineProperty(WrappedFunction, "name", { value: "Function", configurable: true });
    } catch (_) {}
    window.Function = maskNative(WrappedFunction, OrigFunction);
  }
})();