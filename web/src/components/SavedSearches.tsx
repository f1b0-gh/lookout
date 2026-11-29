import { createEffect, createSignal, For, Show } from 'solid-js';
import { Workspace, type State, type SavedSearch } from '../workspace';

export default function SavedSearches(props:{app:Workspace;state:()=>State;sql:()=>string;load:(sql:string)=>void;blocked:()=>boolean}) {
  const [title,setTitle]=createSignal('');
  const [visibility,setVisibility]=createSignal<SavedSearch['visibility']>('private');
  const [opened,setOpened]=createSignal(false);
  const [confirmDelete,setConfirmDelete]=createSignal(false);
  const [loadedNotice,setLoadedNotice]=createSignal(false);
  const loaded=()=>props.state().loadedSearch;
  createEffect(()=>props.state().notice?.kind==='denied',denied=>{
    if(denied){setTitle('');setVisibility('private');setConfirmDelete(false);setLoadedNotice(false);}
  });
  createEffect(()=>loaded()?.id,id=>{if(!id){setConfirmDelete(false);setTitle('');setVisibility('private');setLoadedNotice(false);}});
  const load=async(id:string)=>{
    const value=await props.app.loadSavedSearch(id);
    if(value){setTitle(value.title);setVisibility(value.visibility);setConfirmDelete(false);setLoadedNotice(true);props.load(value.sql);}
  };
  return <Show when={props.app.searchTeam()}><details class="saved-searches" onToggle={event=>{
    setOpened(event.currentTarget.open);
    if(event.currentTarget.open)void props.app.listSavedSearches();
  }}>
    <summary>Saved searches</summary>
    <Show when={opened()}>
      <p class="muted">Load SQL into your draft. Your current UTC window stays in place; run the query when ready.</p>
      <div class="actions"><button class="quiet" type="button" disabled={props.blocked()} onClick={()=>void props.app.listSavedSearches()}>Refresh searches</button></div>
      <ul class="record-list"><For each={props.state().savedSearches}>{item=><li>
        <button class="text-button" type="button" disabled={props.blocked()} onClick={()=>void load(item.id)}>{item.title}</button>
        <small>{item.visibility==='team' ? 'Shared with team' : 'Private'} · revision {item.revision}</small>
      </li>}</For></ul>
      <Show when={!props.state().savedSearches.length && !props.state().busy}><p class="muted">No saved searches on this page.</p></Show>
      <Show when={props.state().searchNextAfter}><button class="quiet" type="button" disabled={props.blocked()} onClick={()=>void props.app.listSavedSearches(true)}>Next searches</button></Show>
      <Show when={loaded()}>{value=><p class="muted">Editing “{value().title}” · revision {value().revision}. <button class="text-button" type="button" disabled={props.blocked()} onClick={()=>void load(value().id)}>Reload current search</button></p>}</Show>
      <Show when={loadedNotice()}><p role="status">Saved SQL loaded into the draft. Review the current time window before running.</p></Show>
      <form onSubmit={event=>{event.preventDefault();setLoadedNotice(false);void props.app.saveSearch({title:title(),sql:props.sql(),visibility:visibility(),update:!!loaded()});}}>
        <fieldset disabled={props.blocked()}>
          <label for="search-title">Search title</label><input id="search-title" required maxlength={256} value={title()} onInput={event=>setTitle(event.currentTarget.value)} />
          <label for="search-visibility">Who can read the SQL?</label><select id="search-visibility" value={visibility()} onChange={event=>setVisibility(event.currentTarget.value as SavedSearch['visibility'])}>
            <option value="private">Private</option><option value="team">This team</option>
          </select>
          <Show when={visibility()==='team'}><p>Sharing exposes the SQL, including literal values, to your team. Team members can edit or delete this search. Only its owner can change visibility.</p></Show>
          <div class="actions"><button type="submit" disabled={!props.sql().trim()}>{loaded() ? 'Update saved search' : 'Save current SQL'}</button>
            <Show when={loaded()}><button class="quiet" type="button" onClick={()=>{props.app.newSearch();setTitle('');setVisibility('private');setLoadedNotice(false);}}>Save as a new search</button>
              <button class="quiet" type="button" onClick={()=>setConfirmDelete(true)}>Delete saved search</button></Show>
          </div>
          <Show when={confirmDelete() && loaded()}><div role="group" aria-label="Confirm search deletion"><p>Delete this saved search? Retained query results are preserved.</p><button type="button" onClick={()=>{setConfirmDelete(false);void props.app.deleteSearch();}}>Confirm delete</button><button class="quiet" type="button" onClick={()=>setConfirmDelete(false)}>Keep search</button></div></Show>
        </fieldset>
      </form>
      <Show when={props.state().searchReceipt}>{receipt=><p role="status">{receipt().deleted ? 'Search deleted.' : `Search saved at revision ${receipt().revision}.`}</p>}</Show>
    </Show>
  </details></Show>;
}
