"use strict";

window.SOCifyWorkspace = (() => {
  const t = value => SOCifyLocale.text(value);
  autopsyLabels.related_case_id = SOCifyLocale.text("القضية المرتبطة");
  let selection = {case_ids: [], items: [], required: true};
  let chosenCases = null;
  async function initialize() {
    selection = await api("/api/investigation-selection");
    const current = Number(document.querySelector('meta[name="case-id"]')?.content || new URLSearchParams(location.search).get("case_id"));
    const active = selection.items.find(item => item.id === current) || selection.items[0];
    const header = document.querySelector("[data-investigation-context]");
    if (header) {
      header.hidden = !selection.required;
      // The sidebar group label above ("Active case") names this control; a caption here would repeat it.
      header.replaceChildren();
      if (selection.items.length) {
        const control = node("select", {"aria-label":t("القضية النشطة")}, selection.items.map(item => node("option", {value:item.id,selected:item.id === active.id,text:`${item.reference} | ${item.title}`})));
        control.addEventListener("change", () => {
          const identifier = Number(control.value);
          if (Number.isSafeInteger(identifier) && identifier > 0 && selection.items.some(item => item.id === identifier)) location.assign(`/cases/${identifier}`);
        });
        header.append(control);
        window.SOCifyWorkbench.bindCase(active);
      } else header.append(node("a", {class:"scope-empty",href:"/cases",text:t("اختر قضية")}));
    }
    const switcher = document.querySelector("[data-account-switch]");
    if (switcher && !switcher.dataset.bound) {
      switcher.dataset.bound = "true";
      switcher.addEventListener("click", async () => {
        try {
          const data = await api("/api/demo/accounts");
          if (!data.enabled) {
            const form = document.querySelector(".account-menu form");
            form.requestSubmit();
            return;
          }
          const content = node("div", {class:"panel-body account-options"}, node("p", {class:"notice"}, metaLine([t("بيئة تجربة معزولة"), t("تبديل الحساب يمسح نطاق التحقيق")], "")));
          for (const user of data.items) content.append(button(metaLine([node("bdi", { "data-user-content": "true", text: user.name }), autopsyLabel(user.role)], ""), async () => {
            try { await api("/api/demo/switch", {method:"POST",body:{user_id:user.id}}); location.assign("/cases"); }
            catch (error) { handleError(error); }
          }));
          content.append(button(t("خروج"), () => document.querySelector(".account-menu form").requestSubmit()));
          autopsyModal(t("تبديل الحساب"),content);
        } catch (error) { handleError(error); }
      });
    }
  }
  function approvalLabel(value) {
    return t({pending:"بانتظار اعتماد المدير",approved:"معتمدة",rejected:"مرفوضة"}[value] || "معتمدة");
  }
  async function select(ids) {
    await api("/api/investigation-selection", {method:"POST",body:{case_ids:ids}});
    location.assign(`/cases/${ids[0]}`);
  }
  function intake(current) {
    if (current.approval_enforced === false && !current.selection_required) return false;
    const review = current.approval || {state:"approved"};
    if (review.state === "approved" && !current.selection_required) return false;
    const root = node("div", {class:"intake-view"}, pageHead(current.title,approvalLabel(review.state)));
    root.append(panel(t("طلب القضية"),node("div", {class:"panel-body"}, [node("bdi", {text:current.reference}),node("p", {text:autopsyLabel(current.context?.reason||"")}),node("p", {text:current.context?.objective||""}),review.reason?node("p", {text:review.reason}):null]),true));
    if (review.state === "pending" && current.can_review_request) {
      const reason = node("textarea", {name:"review_reason",required:true,minlength:3,maxlength:1000});
      const decision = node("select", {name:"decision"}, [node("option", {value:"approved",text:t("اعتماد القضية")}),node("option", {value:"rejected",text:t("رفض الطلب")})]);
      const submit = node("button", {type:"submit",class:"button primary",text:t("حفظ قرار المدير")});
      const form = node("form", {class:"panel-body form-grid"}, [field(t("القرار"),decision),field(t("سبب القرار"),reason),submit]);
      form.addEventListener("submit", async event => {
        event.preventDefault(); submit.disabled = true;
        try { await api(`/api/cases/${current.id}/approval`, {method:"POST",body:{decision:decision.value,version:review.version,reason:reason.value}}); location.reload(); }
        catch (error) { handleError(error); submit.disabled = false; }
      });
      root.append(panel(t("مراجعة المدير"),form,true));
    } else if (review.state === "approved") root.append(button(t("بدء التحقيق في هذه القضية"), () => select([current.id]).catch(handleError), "primary"));
    else root.append(node("p", {class:"notice",text:t("لا يمكن بدء التحقيق قبل اعتماد المدير")}));
    finish(root); return true;
  }
  function chooser(items) {
    // Keep the draft scope across list searches and pagination, only in this page.
    if (chosenCases === null) chosenCases = new Map(selection.items.map(item => [item.id, item]));
    const chosen = chosenCases;
    for (const item of items) {
      if (!chosen.has(item.id)) continue;
      if (item.approval?.state === "approved") chosen.set(item.id, item);
      else chosen.delete(item.id);
    }
    const body = node("div", {class:"case-selection-grid"});
    const selected = node("ul", {class:"case-selected-list", "aria-label":t("القضايا المختارة")});
    const status = node("p", {role:"status",class:"muted"});
    const submit = button(t("بدء التحقيق"), async () => {
      submit.disabled = true;
      try { await select([...chosen.keys()]); }
      catch (error) { handleError(error); submit.disabled = chosen.size === 0; }
    }, "primary");
    // The selection strip sits in the page flow above the cards and only while something is chosen: a floating bar
    // would cover whichever card scrolls beneath it.
    const bar = node("div", {class:"case-chooser-bar", hidden:true}, [status, selected, submit]);
    const update = () => {
      submit.disabled = chosen.size === 0;
      bar.hidden = chosen.size === 0;
      status.replaceChildren(t("المختارة") + " ",node("bdi", {dir:"ltr",text:`${chosen.size} / 2`}));
      selected.replaceChildren(...[...chosen.values()].map(item => {
        const remove = button(t("إلغاء الاختيار"), () => { chosen.delete(item.id); update(); }, "ghost compact");
        remove.setAttribute("aria-label", `${t("إلغاء الاختيار")}: ${item.title}`);
        return node("li", {}, [node("span", {}, [node("bdi", {class:"case-reference",dir:"ltr",text:item.reference}),node("strong", {"data-user-content":"true",text:item.title})]),remove]);
      }));
      body.querySelectorAll("input[type=checkbox]").forEach(input => {
        const item = items.find(value => value.id === Number(input.value));
        input.checked = chosen.has(Number(input.value));
        const unrelated = chosen.size === 1 && !item?.related_case_ids?.includes([...chosen.keys()][0]);
        input.disabled = !!input.closest(".case-selection-locked") || !input.checked && (chosen.size === 2 || unrelated);
      });
    };
    for (const item of items) {
      const input = node("input", {type:"checkbox",value:item.id,checked:chosen.has(item.id),"aria-label":item.title});
      input.addEventListener("change", () => { if (input.checked) chosen.set(item.id, item); else chosen.delete(item.id); update(); });
      // Three zones: what the case is, its facts with the regulatory deadline slot, and the action pinned to the bottom,
      // so every card in a row ends on the same line whatever its title length or badges.
      const label = node("label", {class:"case-selection-label"}, [input,node("span", {}, [node("bdi", {class:"case-reference",dir:"ltr",text:item.reference}),node("strong", {"data-user-content":"true",text:item.title}),item.approval?.state && item.approval.state !== "approved" ? node("small", {text:approvalLabel(item.approval.state)}) : null])]);
      const facts = node("div", {class:"case-card-facts"},[autopsyBadge(item.status, "case"),autopsyBadge(item.severity),personChip(item.assignee_name)]);
      const deadline = node("div", {class:"case-card-sla","data-case-sla":""});
      const card = node("article", {class:"case-selection-card","data-case-id":item.id},[label,facts,deadline,node("div", {class:"case-card-foot"}, linkedButton(t("فتح"),`/cases/${item.id}`,"ghost compact"))]);
      if (item.approval?.state !== "approved") { input.disabled = true; card.classList.add("case-selection-locked"); }
      body.append(card);
    }
    update();
    // Pending requests remain disabled even when the two-case limit changes.
    for (const input of body.querySelectorAll(".case-selection-locked input")) input.disabled = true;
    if (!items.length) body.append(emptyState(t("لا توجد نتائج"), null));
    return node("section", {class:"case-chooser","aria-label":t("مساحة التحقيق")},[bar,body]);
  }
  function relationship(current) {
    if (!current.can_review_request) return null;
    const form = autopsyForm({related_case_id:{required:true,integer:true,min:1,max:Number.MAX_SAFE_INTEGER},reason:{required:true,max:1000}}, async payload => {
      await api(`/api/cases/${current.id}/relationships`, {method:"POST",body:{...payload,related_case_id:Number(payload.related_case_id)}});
      showMessage(t("تم ربط القضيتين؛ يمكنك اختيارهما من صفحة القضايا"), "success");
    });
    return autopsyEditPanel(t("ربط قضية ذات صلة"),node("div", {class:"panel-body"},[form]));
  }
  return {initialize,intake,chooser,approvalLabel,relationship,get selection(){return selection;}};
})();
