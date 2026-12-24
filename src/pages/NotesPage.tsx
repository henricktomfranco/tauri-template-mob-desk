import { useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { Button } from '@/components/Button';
import { Input } from '@/components/Input';
import { cn } from '@/lib/utils';

export default function NotesPage() {
  const { notes, createNote, updateNote, deleteNote, getNotes } = useAuth();
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editTitle, setEditTitle] = useState('');
  const [editContent, setEditContent] = useState('');

  const handleCreate = async () => {
    if (!title.trim() || !content.trim()) return;
    await createNote(title.trim(), content.trim());
    setTitle('');
    setContent('');
  };

  const handleSave = async () => {
    if (!editingId) return;
    await updateNote(editingId, editTitle.trim(), editContent.trim());
    setEditingId(null);
    setEditTitle('');
    setEditContent('');
  };

  const handleEdit = (note: { id: string; title: string; content: string }) => {
    setEditingId(note.id);
    setEditTitle(note.title);
    setEditContent(note.content);
  };

  const handleCancel = () => {
    setEditingId(null);
    setEditTitle('');
    setEditContent('');
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Notes</h1>
          <p className="text-muted-foreground">Your saved notes.</p>
        </div>
        <button onClick={getNotes} className="text-sm text-primary underline-offset-4 hover:underline">
          Refresh
        </button>
      </div>

      <div className="rounded-xl border border-border bg-card p-6 space-y-4">
        <h2 className="text-lg font-semibold">New note</h2>
        <Input
          label="Title"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="Note title"
        />
        <Input
          label="Content"
          value={content}
          onChange={(e) => setContent(e.target.value)}
          placeholder="Write something…"
        />
        <Button onClick={handleCreate} disabled={!title.trim() || !content.trim()}>
          Create note
        </Button>
      </div>

      {editingId && (
        <div className="rounded-xl border border-border bg-card p-6 space-y-4">
          <h2 className="text-lg font-semibold">Edit note</h2>
          <Input
            label="Title"
            value={editTitle}
            onChange={(e) => setEditTitle(e.target.value)}
          />
          <Input
            label="Content"
            value={editContent}
            onChange={(e) => setEditContent(e.target.value)}
          />
          <div className="flex gap-2">
            <Button onClick={handleSave}>Save</Button>
            <Button variant="outline" onClick={handleCancel}>
              Cancel
            </Button>
          </div>
        </div>
      )}

      <div className="rounded-xl border border-border bg-card p-6">
        <h2 className="text-lg font-semibold mb-4">Your notes</h2>
        {notes.length === 0 ? (
          <p className="text-muted-foreground">No notes yet. Create one above.</p>
        ) : (
          <div className="space-y-3">
            {notes.map((note) => (
              <div
                key={note.id}
                className={cn(
                  'p-4 rounded-lg border border-border bg-background flex items-center justify-between',
                  editingId === note.id && 'bg-primary/5 border-primary/20',
                )}
              >
                <div className="flex-1">
                  <h3 className="font-semibold">{note.title}</h3>
                  <p className="text-sm text-muted-foreground line-clamp-2">{note.content}</p>
                  <p className="text-xs text-muted-foreground mt-1">
                    {note.created_at}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {!editingId && (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => handleEdit(note)}
                    >
                      Edit
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="destructive"
                    onClick={() => deleteNote(note.id)}
                  >
                    Delete
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
