export default function Home({ user }: { user: { username: string } }) {
  const cards = [
    { title: 'Overview', subtitle: 'Welcome back to MyApps.', color: 'bg-primary/10 text-primary' },
    { title: 'Projects', subtitle: 'Manage your active projects.', color: 'bg-blue/10 text-blue' },
    { title: 'Tasks', subtitle: 'Track your to-do list.', color: 'bg-green/10 text-green' },
    { title: 'Files', subtitle: 'Access your stored files.', color: 'bg-purple/10 text-purple' },
    { title: 'Reports', subtitle: 'View generated reports.', color: 'bg-orange/10 text-orange' },
    { title: 'Activity', subtitle: 'Recent account activity.', color: 'bg-rose/10 text-rose' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Dashboard</h1>
          <p className="text-muted-foreground">Hello, {user.username}.</p>
        </div>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {cards.map((card) => (
          <div key={card.title} className={cn('rounded-xl border border-border bg-card p-6', card.color)}>
            <h3 className="font-semibold">{card.title}</h3>
            <p className="text-sm text-muted-foreground mt-1">{card.subtitle}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

function cn(...classes: (string | undefined | null | false)[]): string {
  return classes.filter(Boolean).join(' ');
}
