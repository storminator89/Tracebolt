import { useLocale } from './i18n';
import { terminal, type EnrollmentList } from './enrollment-types';

/** Display-only counts from one complete, validated enrollment-domain read.
 * Activation is not proof of a fresh report; ended records are never free slots.
 * Count the entire domain, not only rows visible under the platform/history filter.
 */
export function EnrollmentCapacity({ data }: { data: EnrollmentList }) {
 const [locale] = useLocale();
 const used = data.items.length, available = data.recordLimit - used;
 const activated = data.items.filter(item => item.state === 'activated').length;
 const ended = data.items.filter(item => terminal(item.state)).length;
 const preActivation = used - activated - ended;
 const nearLimit = available > 0 && available <= Math.ceil(data.recordLimit / 5);
 return <section className="enrollment-capacity" aria-label={locale === 'de' ? 'Enrollment-Kapazität' : 'Enrollment capacity'}>
  <details>
   <summary><strong>{locale === 'de' ? `Einträge: ${used}/${data.recordLimit} · ${available} frei` : `Records: ${used}/${data.recordLimit} · ${available} free`}</strong></summary>
   <p>{locale === 'de' ? `Aktiviert: ${activated} · Vor Aktivierung: ${preActivation} · Beendet: ${ended}` : `Activated: ${activated} · Before activation: ${preActivation} · Ended: ${ended}`}</p>
   <p>{locale === 'de' ? 'Nur gespeicherte Einträge dieses Bereichs, keine Live-Daten. Auch beendete Einträge zählen. Eine Aktivierung bestätigt keinen neuen Bericht. Freie Plätze sind keine Reservierung; Einladungslimits gelten weiterhin.' : 'Stored records in this enrollment domain, not live status. Ended records still count. Activation does not confirm a fresh report. Free slots do not reserve admission or override invitation or pending limits.'}</p>
  </details>
  {(nearLimit || available === 0) && <p role="status">{locale === 'de'
   ? `${available === 0 ? 'Eintragslimit erreicht.' : 'Eintragslimit fast erreicht.'} Abbrechen oder Widerrufen schafft keinen Platz. Enrollment-Zustand und Replay-Ledger nicht löschen.`
   : `${available === 0 ? 'Record limit reached.' : 'Nearing the record limit.'} Canceling or revoking does not free slots. Do not delete enrollment state or replay ledgers.`}</p>}
 </section>;
}
