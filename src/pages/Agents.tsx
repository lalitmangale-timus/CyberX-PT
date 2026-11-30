import { agents } from '../data/agents';
import { useUi } from '../context/UiContext';

const steps = [
  ['1 · Scope', 'done'], ['2 · Plan', 'done'], ['3 · Run specialized tools', 'now'], ['4 · Validate evidence', ''], ['5 · Report', ''],
];

export default function Agents() {
  const { notify } = useUi();
  return (
    <>
      <p className="pageintro">Specialist AI roles support the testing workflow. The demo shows how planning, scanning, validation and reporting fit together.</p>
      <div className="agentgrid">
        {agents.map((a) => (
          <button key={a.name} className="agentcard" onClick={() => notify(`${a.name}: demonstration role, not a live agent`)}>
            <span className="agent-ico">{a.icon}</span>
            <h4>{a.name}</h4>
            <p>{a.description}</p>
            <span className="pill green">Available in design</span>
          </button>
        ))}
      </div>
      <div className="card" style={{ marginTop: 17, height: 'auto' }}>
        <div className="cardhead"><h3>Orchestration workflow</h3><span className="pill green">On demand</span></div>
        <div className="steps">
          {steps.map(([label, cls]) => <span key={label} className={`step ${cls}`}>{label}</span>)}
        </div>
        <p className="subtle">The AI coordinates approved tools; it does not receive unrestricted access to infrastructure.</p>
      </div>
    </>
  );
}
