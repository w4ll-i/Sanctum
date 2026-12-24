import {
  Banknote, Bitcoin, BookOpen, Briefcase, Camera, Car, Cloud, Code, Coffee, CreditCard, Database, Folder, Gamepad2, Gift, Globe,
  GraduationCap, HeartPulse, House, IdCard, KeyRound, Landmark, Laptop, Mail, MessageCircle, Music, Phone, Plane, Printer, Server,
  Shield, ShoppingCart, StickyNote, Tv, Users, Wifi, Zap, type LucideIcon,
} from "lucide-react";
import type { Icon, ItemType } from "../api/types";

export const BUILTIN: Record<string, LucideIcon> = {
  globe: Globe, mail: Mail, bank: Landmark, card: CreditCard, money: Banknote, cart: ShoppingCart, briefcase: Briefcase, house: House,
  server: Server, wifi: Wifi, cloud: Cloud, database: Database, code: Code, laptop: Laptop, phone: Phone, printer: Printer,
  game: Gamepad2, tv: Tv, music: Music, camera: Camera, chat: MessageCircle, people: Users, school: GraduationCap, book: BookOpen,
  health: HeartPulse, car: Car, plane: Plane, coffee: Coffee, gift: Gift, bitcoin: Bitcoin, power: Zap, shield: Shield,
};
const BY_TYPE: Record<ItemType, LucideIcon> = {
  login: Globe, passkey: KeyRound, card: CreditCard, secure_note: StickyNote, identity: IdCard, folder: Folder,
};
// The core writes binary data as unpadded base64url.
const toStd = (d: string) => d.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(d.length / 4) * 4, "=");
const toUrl = (d: string) => d.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const IMAGE = /^image\/(png|jpeg|webp|gif)$/;

export function Glyph({ icon, type, name, big }: { icon: Icon | null; type: ItemType; name: string; big?: boolean }) {
  const size = big ? 26 : 18;
  let inner;
  if (icon && "custom" in icon && IMAGE.test(icon.custom.mime)) inner = <img alt="" src={`data:${icon.custom.mime};base64,${toStd(icon.custom.data)}`} />;
  else {
    const I = icon && "builtin" in icon && Object.hasOwn(BUILTIN, icon.builtin) ? BUILTIN[icon.builtin] : undefined;
    const initial = Array.from(name.trim())[0]?.toUpperCase();
    if (I) inner = <I size={size} />;
    else if (type === "login" && initial) inner = initial;
    else { const T = BY_TYPE[type]; inner = <T size={size} />; }
  }
  return <div className={big ? "glyph big" : "glyph"} aria-hidden>{inner}</div>;
}

/** Shrinks an image to a small square-ish PNG, on this computer. */
export async function imageToIcon(file: File): Promise<Icon> {
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, 96 / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(bitmap.width * scale));
  canvas.height = Math.max(1, Math.round(bitmap.height * scale));
  canvas.getContext("2d")!.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  bitmap.close();
  return { custom: { mime: "image/png", data: toUrl(canvas.toDataURL("image/png").split(",")[1]!) } };
}
