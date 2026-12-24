// The import code reports what it left out in English. This gives the French text.
// A test compares these keys with the Rust sources.

/** Texts that a total follows: "… (count: 3)". */
export const COUNTED: Record<string, string> = {
  "archived items imported as ordinary items": "éléments archivés importés comme des éléments ordinaires",
  "custom fields whose hidden status is unknown, imported as hidden": "champs personnalisés importés comme masqués, faute de savoir s'ils l'étaient",
  "encrypted values in entry history not imported": "valeurs chiffrées de l'historique non importées",
  "entries whose attachments are not imported": "entrées dont les pièces jointes ne sont pas importées",
  "entries whose auto-type settings are not imported": "entrées dont les réglages de saisie automatique ne sont pas importés",
  "entries whose expiry date is not imported": "entrées dont la date d'expiration n'est pas importée",
  "entries with older versions, of which only the passwords are kept": "entrées avec d'anciennes versions, dont seuls les mots de passe sont gardés",
  "icons not imported": "icônes non importées",
  "items from the trash imported as ordinary items": "éléments de la corbeille importés comme des éléments ordinaires",
  "items in the recycle bin not imported": "éléments de la corbeille non importés",
  "items lose their master password re-prompt": "éléments qui ne redemanderont plus le mot de passe maître",
  "items lose their organization collections": "éléments qui perdent leurs collections d'organisation",
  "items over 16 MiB not imported": "éléments de plus de 16 Mio non importés",
  "items whose passkeys are not imported": "éléments dont les clés d'accès (passkeys) ne sont pas importées",
  "linked custom fields lose their link": "champs personnalisés liés qui perdent leur lien",
  "notes of the root group not imported": "notes du groupe racine non importées",
  "old passwords without a readable date": "anciens mots de passe sans date lisible",
  "oldest passwords left out of too long histories": "mots de passe les plus anciens retirés d'historiques trop longs",
  "records of another type imported as logins": "fiches d'un autre type importées comme des identifiants",
  "repeated JSON keys, only the last value kept": "clés JSON répétées, seule la dernière valeur est gardée",
  "tags of the root group not imported": "étiquettes du groupe racine non importées",
  "URL matching rules not imported": "règles de correspondance d'adresses non importées",
  "URLs containing a comma, kept as one address": "adresses contenant une virgule, gardées en une seule adresse",
  "values containing a backslash before a quote, kept as written": "valeurs contenant une barre oblique inverse avant un guillemet, gardées telles quelles",
  "values of an unexpected type not imported": "valeurs d'un type inattendu non importées",
  "values that do not fit the item type not imported": "valeurs qui ne correspondent pas au type de l'élément, non importées",
  "column {} not imported": "colonne {} non importée",
  "unknown field {} ignored": "champ inconnu {} ignoré",
};

/** Texts about one place in the file. `{}` stands for a number or a quoted name. */
export const SINGLE: Record<string, string> = {
  "no items found": "aucun élément trouvé",
  "{} more warnings not shown": "{} autres avertissements non affichés",
  "item {}: no useful field, skipped": "élément {} : aucun champ utile, ignoré",
  "item {}: its folder is not in the file": "élément {} : son dossier n'est pas dans le fichier",
  "item {}: unsupported type {}, imported as a secure note without its type-specific data": "élément {} : type {} non pris en charge, importé comme une note, sans les données propres à ce type",
  "item {}: could not be decrypted, skipped": "élément {} : impossible à déchiffrer, ignoré",
  "item {}: unreadable content, skipped": "élément {} : contenu illisible, ignoré",
  "item {}: unknown type, imported as a secure note": "élément {} : type inconnu, importé comme une note",
  "row {}: not valid UTF-8, skipped": "ligne {} : texte illisible (UTF-8 non valide), ignorée",
  "row {}: values beyond the last column ignored": "ligne {} : valeurs au-delà de la dernière colonne ignorées",
  "row {}: no useful field, skipped": "ligne {} : aucun champ utile, ignorée",
  "row {}: record type not supported in CSV, imported as a secure note": "ligne {} : type de fiche non pris en charge en CSV, importée comme une note",
  "entry {}: field {} is encrypted in this file and was not imported": "entrée {} : le champ {} est chiffré dans ce fichier et n'a pas été importé",
  "entry {}: no useful field, skipped": "entrée {} : aucun champ utile, ignorée",
};

const VALUE = String.raw`("(?:[^"\\]|\\.)*"|-?\d+)`;
const compile = (table: Record<string, string>) => Object.entries(table).map(([en, fr]) => ({
  pattern: new RegExp("^" + en.split("{}").map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(VALUE) + "$"),
  fr,
}));
const counted = compile(COUNTED), single = compile(SINGLE);

function look(table: typeof counted, text: string): string | null {
  for (const { pattern, fr } of table) {
    const values = pattern.exec(text)?.slice(1);
    // The quotes of a name become French ones; the name itself stays as it is.
    if (values) return fr.replace(/\{\}/g, () => values.shift()!.replace(/^"([\s\S]*)"$/, (_, name: string) => `« ${name} »`));
  }
  return null;
}

/** The warning in the language of the interface; one that is not known stays in English. */
export function importWarning(text: string, locale: string): string {
  if (locale !== "fr") return text;
  const total = /^([\s\S]*) \(count: (\d+)\)$/.exec(text);
  const found = total ? look(counted, total[1]!) : look(single, text);
  if (found === null) return text;
  return total ? `${found} (${total[2]})` : found;
}
