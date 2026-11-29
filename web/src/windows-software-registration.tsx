const copy = {
    en: { unavailable: 'Display name unavailable', empty: 'Display name empty' },
    de: { unavailable: 'Anzeigename nicht verfügbar', empty: 'Anzeigename leer' },
};

/** Use only the already captured opaque ID when Windows supplied no name. */
export function WindowsSoftwareRegistrationName({ name, registrationId, locale }: { name: string | null; registrationId: string; locale: 'en' | 'de' }) {
    if (name?.trim()) return <bdi>{name}</bdi>;
    const id = `id:${registrationId}`;
    const label = name === null ? copy[locale].unavailable : copy[locale].empty;
    return <div className="windows-software-registration">
        <code title={id}>id:{registrationId.slice(0, 12)}</code>
        <span className="windows-full-software-missing">{label}</span>
    </div>;
}
