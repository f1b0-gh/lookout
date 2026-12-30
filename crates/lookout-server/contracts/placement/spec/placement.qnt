module placement {
  type State = { valid:bool, present:bool, pin:bool, live:bool, active:bool,
    badRoute:bool, badOpen:bool, uncertain:bool }
  pure val start = {valid:true,present:false,pin:true,live:true,active:false,
    badRoute:false,badOpen:false,uncertain:false}
  pure def advance(t:State,e:str,weak:bool):State = {
    val route = t.valid and t.live
    val create = (e=="init" or e=="lost") and not(t.present) and (weak or route)
    val existing = (e=="serve" or e=="retry") and (weak or (route and t.present and t.pin))
    {valid:t.valid and e!="alias" and e!="missing" and e!="invalid",
     present:t.present or create,
     pin:t.pin and e!="foreign",live:t.live and e!="withdraw",
     active: if(Set("crash","withdraw","lost","alias","missing","invalid","foreign").contains(e))
       false else t.active or create or existing,
     badRoute:t.badRoute or ((create or existing) and not(route)),
     badOpen:t.badOpen or (existing and not(t.present and t.pin)),
     uncertain: if(create and e=="lost") true else t.uncertain and not(existing)}
  }
  var event:str
  var s:State
  action init = all {event'="initState",s'=start}
  action step = {
    nondet e=Set("init","lost","serve","retry","alias","missing","invalid","foreign","crash","withdraw").oneOf()
    all {event'=e,s'=advance(s,e,false)}
  }
  val Isolated=not(s.badRoute)
  val Existing=not(s.badOpen)
  val safe=Isolated and Existing
  pure def trace(es:List[str],w:bool):State=es.foldl(start,(t,e)=>advance(t,e,w))
  run aliasTest=assert(trace(["alias","init"],true).badRoute and not(trace(["alias","init"],false).present))
  run missingTest=assert(trace(["serve"],true).badOpen and not(trace(["serve"],false).active))
  run pinTest=assert(trace(["init","crash","foreign","retry"],true).badOpen and not(trace(["init","crash","foreign","retry"],false).active))
  run lostTest=assert(trace(["lost","crash","retry"],false).active and not(trace(["lost","crash","retry"],false).uncertain))
  run withdrawTest=assert(trace(["init","withdraw","retry"],true).badRoute and not(trace(["init","withdraw","retry"],false).active))
  run okTest=assert(trace(["init","crash","serve"],false).active)
}
