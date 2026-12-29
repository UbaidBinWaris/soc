package io.github.ubaidbinwaris.soc.load

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.celzero.bravedns.databinding.SocItemLoadBinding
import com.celzero.bravedns.util.UIUtils.fetchColor
import com.celzero.bravedns.util.Utilities

class LoadAdapter(private val text: LoadText, private val onOpen: (AppLoad) -> Unit) :
    ListAdapter<LoadAdapter.Row, LoadAdapter.Holder>(Difference) {

    data class Row(val app: AppLoad, val filter: LoadFilter)

    fun show(apps: List<AppLoad>, filter: LoadFilter) {
        submitList(apps.map { Row(it, filter) })
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder =
        Holder(SocItemLoadBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun onBindViewHolder(holder: Holder, position: Int) = holder.bind(getItem(position))

    inner class Holder(private val b: SocItemLoadBinding) : RecyclerView.ViewHolder(b.root) {
        fun bind(row: Row) {
            val (app, filter) = row
            val context = b.root.context
            b.icon.setImageDrawable(
                app.packageName?.let { Utilities.getIcon(context, it, app.label) }
                    ?: Utilities.getDefaultIcon(context)
            )
            b.name.text = app.label
            b.detail.text = text.rowDetail(app, filter)
            b.verdict.setText(text.verdict(app.judgement.verdict))
            b.verdict.setTextColor(fetchColor(context, text.verdictColor(app.judgement.verdict)))
            b.root.setOnClickListener { onOpen(app) }
        }
    }

    private object Difference : DiffUtil.ItemCallback<Row>() {
        override fun areItemsTheSame(old: Row, new: Row): Boolean = old.app.uid == new.app.uid

        override fun areContentsTheSame(old: Row, new: Row): Boolean = old == new
    }
}
