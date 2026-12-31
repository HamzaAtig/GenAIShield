import { usePrefs } from "../lib/prefs";
import { combosOf, said, techsOf, useStack } from "../lib/stack";
import { Mark } from "./ui";

/** What the declared technologies would add to a test, and the chains they make possible. */
export default function StackPreview({ chosen }: { chosen: string[] }) {
  const { t, lang } = usePrefs();
  const stack = useStack();
  const techs = techsOf(stack, chosen);
  const combos = combosOf(stack, chosen);
  if (techs.length === 0) return <p className="text-lab-muted">{t("stack.none")}</p>;
  return (
    <div className="grid lg:grid-cols-2 gap-4">
      <div>
        <div className="mb-1.5 text-xs text-lab-muted">{t("stack.adds", { n: techs.length })}</div>
        <ul className="space-y-2">
          {techs.map((tech) => (
            <li key={tech.id}>
              <span className="font-medium text-lab-ink">{said(tech.label, lang)}</span>
              <span className="text-lab-ink2"> : {tech.adds[lang]}</span>
            </li>
          ))}
        </ul>
      </div>
      <div>
        <div className="mb-1.5 text-xs text-lab-muted">{t("stack.combos", { n: combos.length })}</div>
        {combos.length === 0 ? <p className="text-lab-muted">{t("stack.combos.none")}</p> : (
          <ul className="space-y-2">
            {combos.map((combo) => (
              <li key={combo.id} className="flex items-start gap-2">
                <span className="mt-1"><Mark kind="square" tone="human" /></span>
                <span><span className="font-medium text-lab-ink">{combo.title[lang]}</span>
                  <span className="block text-lab-ink2">{combo.why[lang]}</span></span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
