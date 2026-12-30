import { useEffect, useRef } from 'react';
import { Compartment, EditorState, type Extension } from '@codemirror/state';
import {
  crosshairCursor,
  drawSelection,
  EditorView,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  keymap,
  lineNumbers,
  rectangularSelection,
} from '@codemirror/view';
import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands';
import {
  bracketMatching,
  defaultHighlightStyle,
  foldGutter,
  foldKeymap,
  indentOnInput,
  syntaxHighlighting,
} from '@codemirror/language';
import { highlightSelectionMatches, search, searchKeymap } from '@codemirror/search';
import { javascript } from '@codemirror/lang-javascript';
import { json } from '@codemirror/lang-json';
import { html } from '@codemirror/lang-html';
import { css } from '@codemirror/lang-css';
import { php } from '@codemirror/lang-php';
import { python } from '@codemirror/lang-python';
import { sql } from '@codemirror/lang-sql';
import { oneDark } from '@codemirror/theme-one-dark';
import type { Theme } from '../../lib/theme';
import type { EditorLanguageId } from './fileUtils';

export interface CodeEditorInnerProps {
  value: string;
  languageId: EditorLanguageId;
  theme: Theme;
  readOnly?: boolean;
  onChange: (nextValue: string) => void;
  onSaveShortcut?: () => void;
}

function getLanguageExtension(lang: EditorLanguageId): Extension {
  switch (lang) {
    case 'javascript':
      return javascript();
    case 'jsx':
      return javascript({ jsx: true });
    case 'typescript':
      return javascript({ typescript: true });
    case 'tsx':
      return javascript({ jsx: true, typescript: true });
    case 'json':
      return json();
    case 'html':
      return html();
    case 'css':
      return css();
    case 'php':
      return php();
    case 'python':
      return python();
    case 'sql':
      return sql();
    case 'text':
    default:
      return [];
  }
}

const baseLayoutTheme = EditorView.theme({
  '&': {
    height: '100%',
    fontSize: '13px',
    fontFamily:
      '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
  },
  '.cm-scroller': {
    overflow: 'auto',
    fontFamily:
      '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
    lineHeight: '1.6',
  },
  '.cm-content': {
    padding: '12px 0',
  },
  '.cm-gutters': {
    borderRightWidth: '1px',
    userSelect: 'none',
  },
  '&.cm-focused': {
    outline: 'none',
  },
});

const darkSurfaceTheme = EditorView.theme(
  {
    '&': {
      backgroundColor: '#0b1120',
      color: '#e2e8f0',
    },
    '.cm-gutters': {
      backgroundColor: '#090d16',
      color: '#64748b',
      borderRightColor: 'rgba(148, 163, 184, 0.14)',
    },
    '.cm-activeLineGutter': {
      backgroundColor: 'rgba(56, 189, 248, 0.10)',
      color: '#e2e8f0',
    },
    '.cm-activeLine': {
      backgroundColor: 'rgba(56, 189, 248, 0.06)',
    },
  },
  { dark: true },
);

const lightSurfaceTheme = EditorView.theme(
  {
    '&': {
      backgroundColor: '#ffffff',
      color: '#0f172a',
    },
    '.cm-gutters': {
      backgroundColor: '#f8fafd',
      color: '#64748b',
      borderRightColor: 'rgba(15, 23, 42, 0.09)',
    },
    '.cm-activeLineGutter': {
      backgroundColor: 'rgba(2, 132, 199, 0.08)',
      color: '#0f172a',
    },
    '.cm-activeLine': {
      backgroundColor: 'rgba(2, 132, 199, 0.05)',
    },
    '.cm-cursor': {
      borderLeftColor: '#0284c7',
    },
    '.cm-selectionBackground, ::selection': {
      backgroundColor: 'rgba(2, 132, 199, 0.18)',
    },
  },
  { dark: false },
);

function getThemeExtension(theme: Theme): Extension {
  return theme === 'dark' ? [oneDark, darkSurfaceTheme] : [lightSurfaceTheme];
}

function ensureRangeRectsSupport(): void {
  if (typeof Range === 'undefined') return;
  if (typeof Range.prototype.getClientRects !== 'function') {
    Range.prototype.getClientRects = () =>
      ({
        length: 0,
        item: () => null,
        [Symbol.iterator]: function* () {},
      }) as unknown as DOMRectList;
  }
  if (typeof Range.prototype.getBoundingClientRect !== 'function') {
    Range.prototype.getBoundingClientRect = () =>
      ({
        x: 0,
        y: 0,
        width: 0,
        height: 0,
        top: 0,
        right: 0,
        bottom: 0,
        left: 0,
        toJSON: () => ({}),
      }) as DOMRect;
  }
}

export default function CodeEditorInner({
  value,
  languageId,
  theme,
  readOnly = false,
  onChange,
  onSaveShortcut,
}: CodeEditorInnerProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);

  const onChangeRef = useRef(onChange);
  const onSaveRef = useRef(onSaveShortcut);
  onChangeRef.current = onChange;
  onSaveRef.current = onSaveShortcut;

  const themeCompRef = useRef(new Compartment());
  const langCompRef = useRef(new Compartment());
  const readOnlyCompRef = useRef(new Compartment());

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    ensureRangeRectsSupport();

    const saveKeymap = keymap.of([
      {
        key: 'Mod-s',
        preventDefault: true,
        run: () => {
          onSaveRef.current?.();
          return true;
        },
      },
    ]);

    const state = EditorState.create({
      doc: value,
      extensions: [
        baseLayoutTheme,
        lineNumbers(),
        highlightActiveLineGutter(),
        highlightSpecialChars(),
        history(),
        foldGutter(),
        drawSelection(),
        EditorState.allowMultipleSelections.of(true),
        indentOnInput(),
        syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
        bracketMatching(),
        rectangularSelection(),
        crosshairCursor(),
        highlightActiveLine(),
        highlightSelectionMatches(),
        search({ top: true }),
        saveKeymap,
        keymap.of([
          ...defaultKeymap,
          ...historyKeymap,
          ...searchKeymap,
          ...foldKeymap,
          indentWithTab,
        ]),
        themeCompRef.current.of(getThemeExtension(theme)),
        langCompRef.current.of(getLanguageExtension(languageId)),
        readOnlyCompRef.current.of([
          EditorState.readOnly.of(readOnly),
          EditorView.editable.of(!readOnly),
        ]),
        EditorView.contentAttributes.of({
          'aria-label': 'Code editor content',
          'data-testid': 'codemirror-content',
        }),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
      ],
    });

    const view = new EditorView({ state, parent: host });
    viewRef.current = view;

    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // Mount once; dynamic prop updates are applied via compartments & doc sync below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Reconfigure theme dynamically when global useTheme() changes
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: themeCompRef.current.reconfigure(getThemeExtension(theme)),
    });
  }, [theme]);

  // Reconfigure syntax language dynamically
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: langCompRef.current.reconfigure(getLanguageExtension(languageId)),
    });
  }, [languageId]);

  // Reconfigure readOnly state dynamically
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: readOnlyCompRef.current.reconfigure([
        EditorState.readOnly.of(readOnly),
        EditorView.editable.of(!readOnly),
      ]),
    });
  }, [readOnly]);

  // Sync external document reloads without disturbing in-editor typing
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const currentDoc = view.state.doc.toString();
    if (value !== currentDoc) {
      view.dispatch({
        changes: { from: 0, to: currentDoc.length, insert: value },
      });
    }
  }, [value]);

  return (
    <div
      ref={hostRef}
      data-testid="codemirror-editor"
      className="h-full w-full overflow-hidden"
    />
  );
}
