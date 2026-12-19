import Foundation
import WebKit

public enum DarkModeScript {
  @MainActor
  public static func makeUserScript() -> WKUserScript {
    WKUserScript(
      source: scriptSource,
      injectionTime: .atDocumentEnd,
      forMainFrameOnly: true,
      in: .defaultClient
    )
  }

  public static let scriptSource: String = #"""
    (function() {
      'use strict';

      var DARK_CLASS = 'data-mail-dark';
      var APPLIED_ATTR = 'data-mail-dark-applied';
      var ownedStyleEl = null;
      var isForcedLight = false;
      var darkMediaQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

      function isSystemDark() {
        return !!(darkMediaQuery && darkMediaQuery.matches);
      }

      function parseRGB(colorStr) {
        if (!colorStr || typeof colorStr !== 'string') return null;
        var s = colorStr.trim().toLowerCase();
        if (s === 'transparent' || s === 'none' || s === '') return null;
        var m = s.match(/^rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)(?:\s*,\s*(\d+(?:\.\d+)?))?\s*\)$/);
        if (m) {
          var a = m[4] !== undefined ? parseFloat(m[4]) : 1.0;
          return { r: parseFloat(m[1]), g: parseFloat(m[2]), b: parseFloat(m[3]), a: a };
        }
        return null;
      }

      function parseHexColor(hexStr) {
        if (!hexStr || typeof hexStr !== 'string') return null;
        var h = hexStr.trim().replace(/^#/, '');
        if (h.length === 3) {
          h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
        }
        if (!/^[0-9a-fA-F]{6}$/.test(h)) return null;
        return {
          r: parseInt(h.slice(0, 2), 16),
          g: parseInt(h.slice(2, 4), 16),
          b: parseInt(h.slice(4, 6), 16),
          a: 1.0
        };
      }

      function linearize(channel) {
        var c = channel / 255.0;
        return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
      }

      function relativeLuminance(rgb) {
        return 0.2126 * linearize(rgb.r) + 0.7152 * linearize(rgb.g) + 0.0722 * linearize(rgb.b);
      }

      function detectNativeDarkMode() {
        var metas = document.querySelectorAll('meta[name="color-scheme"], meta[name="supported-color-schemes"]');
        for (var i = 0; i < metas.length; i++) {
          var meta = metas[i];
          if (!(meta instanceof HTMLMetaElement)) continue;
          var content = (meta.getAttribute('content') || '').toLowerCase();
          if (/\bdark\b/.test(content)) {
            return true;
          }
        }

        try {
          var sheets = document.styleSheets;
          for (var j = 0; j < sheets.length; j++) {
            var sheet = sheets[j];
            if (!sheet || !sheet.cssRules) continue;
            var rules = sheet.cssRules;
            for (var k = 0; k < rules.length; k++) {
              var rule = rules[k];
              if (rule instanceof CSSMediaRule) {
                var mediaText = (rule.conditionText || rule.media.mediaText || '').toLowerCase();
                if (mediaText.indexOf('prefers-color-scheme') !== -1 && mediaText.indexOf('dark') !== -1) {
                  return true;
                }
              }
            }
          }
        } catch (e) {
          // Cross-origin or inaccessible stylesheet
        }
        return false;
      }

      function ensureOwnedStyle() {
        if (ownedStyleEl && ownedStyleEl.parentNode) {
          return ownedStyleEl;
        }
        var styleEl = document.createElement('style');
        styleEl.textContent = [
          'html.' + DARK_CLASS + ', html.' + DARK_CLASS + ' body {',
          '  background-color: #121214 !important;',
          '  color: #F2F2F7 !important;',
          '}',
          'html.' + DARK_CLASS + ' a { color: #8AB4F8 !important; }',
          'html.' + DARK_CLASS + ' hr { border-color: #38383A !important; }'
        ].join('\n');
        var target = (document.head instanceof HTMLHeadElement) ? document.head : document.documentElement;
        if (target instanceof HTMLElement) {
          target.appendChild(styleEl);
        }
        ownedStyleEl = styleEl;
        return styleEl;
      }

      function shouldSkipElement(el) {
        var tag = el.tagName;
        if (tag === 'IMG' || tag === 'PICTURE' || tag === 'VIDEO' || tag === 'CANVAS' || tag === 'STYLE' || tag === 'SCRIPT') {
          return true;
        }
        if (typeof SVGElement !== 'undefined' && el instanceof SVGElement) {
          return true;
        }
        if (el.closest && el.closest('svg')) {
          return true;
        }
        return false;
      }

      function cacheOriginals(el) {
        if (el.getAttribute(APPLIED_ATTR) === '1') return;
        el.setAttribute('data-mail-orig-bg', el.style.getPropertyValue('background-color') || '');
        el.setAttribute('data-mail-orig-bg-pri', el.style.getPropertyPriority('background-color') || '');
        el.setAttribute('data-mail-orig-color', el.style.getPropertyValue('color') || '');
        el.setAttribute('data-mail-orig-color-pri', el.style.getPropertyPriority('color') || '');
        el.setAttribute('data-mail-orig-border', el.style.getPropertyValue('border-color') || '');
        el.setAttribute('data-mail-orig-border-pri', el.style.getPropertyPriority('border-color') || '');
        el.setAttribute(APPLIED_ATTR, '1');
      }

      function applyTier1DarkMode() {
        var docEl = document.documentElement;
        if (!(docEl instanceof HTMLElement)) return;

        ensureOwnedStyle();
        docEl.classList.add(DARK_CLASS);

        var nodes = document.querySelectorAll('*');
        var mutations = [];

        // Pass 1 (read-only): compute needed overrides without mutating DOM styles
        for (var i = 0; i < nodes.length; i++) {
          var node = nodes[i];
          if (!(node instanceof HTMLElement)) continue;
          if (shouldSkipElement(node)) continue;

          var computed = window.getComputedStyle(node);
          if (computed.backgroundImage && computed.backgroundImage !== 'none') {
            continue;
          }
          var isRoot = (node === docEl || node === document.body);
          var targetSurface = isRoot ? '#121214' : '#1C1C1E';

          var bgRGB = parseRGB(computed.backgroundColor);
          if (!bgRGB && node.hasAttribute('bgcolor')) {
            bgRGB = parseHexColor(node.getAttribute('bgcolor'));
          }

          var textRGB = parseRGB(computed.color);

          var needsBgOverride = false;
          if (isRoot) {
            if (!bgRGB || bgRGB.a < 0.1 || relativeLuminance(bgRGB) > 0.55) {
              needsBgOverride = true;
            }
          } else if (bgRGB && bgRGB.a > 0.1 && relativeLuminance(bgRGB) > 0.55) {
            needsBgOverride = true;
          }

          var needsTextOverride = false;
          var isLink = (node.tagName === 'A');
          if (textRGB && textRGB.a > 0.1 && relativeLuminance(textRGB) < 0.45) {
            needsTextOverride = true;
          }

          var borderRGB = parseRGB(computed.borderTopColor);
          var needsBorderOverride = !!(borderRGB && borderRGB.a > 0.1 && relativeLuminance(borderRGB) > 0.55);

          if (needsBgOverride || needsTextOverride || needsBorderOverride) {
            mutations.push({
              node: node,
              bg: needsBgOverride ? targetSurface : null,
              color: needsTextOverride ? (isLink ? '#8AB4F8' : '#F2F2F7') : null,
              border: needsBorderOverride ? '#38383A' : null
            });
          }
        }

        // Pass 2 (write-only): cache originals and apply style overrides
        for (var j = 0; j < mutations.length; j++) {
          var m = mutations[j];
          cacheOriginals(m.node);
          if (m.bg !== null) {
            m.node.style.setProperty('background-color', m.bg, 'important');
          }
          if (m.color !== null) {
            m.node.style.setProperty('color', m.color, 'important');
          }
          if (m.border !== null) {
            m.node.style.setProperty('border-color', m.border, 'important');
          }
        }
      }

      function restoreLightMode() {
        var docEl = document.documentElement;
        if (docEl instanceof HTMLElement) {
          docEl.classList.remove(DARK_CLASS);
        }
        if (ownedStyleEl && ownedStyleEl.parentNode) {
          ownedStyleEl.parentNode.removeChild(ownedStyleEl);
        }
        ownedStyleEl = null;
        var nodes = document.querySelectorAll('[' + APPLIED_ATTR + '="1"]');
        for (var i = 0; i < nodes.length; i++) {
          var node = nodes[i];
          if (!(node instanceof HTMLElement)) continue;

          var origBg = node.getAttribute('data-mail-orig-bg') || '';
          var origBgPri = node.getAttribute('data-mail-orig-bg-pri') || '';
          if (origBg) {
            node.style.setProperty('background-color', origBg, origBgPri);
          } else {
            node.style.removeProperty('background-color');
          }

          var origColor = node.getAttribute('data-mail-orig-color') || '';
          var origColorPri = node.getAttribute('data-mail-orig-color-pri') || '';
          if (origColor) {
            node.style.setProperty('color', origColor, origColorPri);
          } else {
            node.style.removeProperty('color');
          }

          var origBorder = node.getAttribute('data-mail-orig-border') || '';
          var origBorderPri = node.getAttribute('data-mail-orig-border-pri') || '';
          if (origBorder) {
            node.style.setProperty('border-color', origBorder, origBorderPri);
          } else {
            node.style.removeProperty('border-color');
          }

          node.removeAttribute(APPLIED_ATTR);
        }
      }

      var hasNativeDark = detectNativeDarkMode();
      window.__rookHasNativeDarkMode = hasNativeDark;

      window.__rookSetForceDarkMode = function(enabled) {
        if (window.__rookHasNativeDarkMode) {
          return false;
        }
        isForcedLight = !enabled;
        if (enabled && isSystemDark()) {
          applyTier1DarkMode();
        } else {
          restoreLightMode();
        }
        return true;
      };

      if (darkMediaQuery && typeof darkMediaQuery.addEventListener === 'function') {
        darkMediaQuery.addEventListener('change', function(e) {
          if (window.__rookHasNativeDarkMode || isForcedLight) return;
          if (e.matches) {
            applyTier1DarkMode();
          } else {
            restoreLightMode();
          }
        });
      }

      if (!hasNativeDark && isSystemDark()) {
        applyTier1DarkMode();
      }
    })();
    """#
}
